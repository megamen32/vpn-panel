//! Compatibility projections for the existing advanced dashboard.
use super::{operations, ContentType, StatusCode, WebResponse};
use bez_platform::policy::exit_country as country;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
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
        .and_then(|root| operations::read_json(&root.join("config-base.json")).ok())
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
fn group_metadata(
    policy: &Value,
    recommended: &Value,
) -> (Map<String, Value>, Map<String, Value>, Map<String, Value>) {
    let mut names = Map::new();
    let mut strategies = Map::new();
    let mut enabled = Map::new();
    // Recommendations retain names for a removed preset's existing history.
    // Effective rows override display names and also include disabled groups.
    for (source, active) in [(recommended, false), (policy, true)] {
        for group in array(&source["groups"]) {
            let Some(id) = group["id"].as_str() else {
                continue;
            };
            let tag = group["routingTag"]
                .as_str()
                .map(str::to_owned)
                .unwrap_or_else(|| format!("bez-user-{id}"));
            names.insert(tag.clone(), group["name"].clone());
            strategies.insert(tag.clone(), group["strategy"].clone());
            enabled.insert(tag, json!(active && group["enabled"] != false));
        }
    }
    (names, strategies, enabled)
}
pub(super) fn status(mut state: Value) -> Value {
    let config = config();
    let base = base_config();
    let policy =
        crate::native_cli::effective_site_policy().unwrap_or_else(|_| json!({"groups":[]}));
    let recommended =
        json!({"groups":crate::native_cli::historical_site_groups().unwrap_or_else(|_| json!([]))});
    let (names, strategies, enabled) = group_metadata(&policy, &recommended);
    let candidates = array(&state["endpoint"]["candidates"]);
    let mut measurements = Map::new();
    for row in &candidates {
        if let Some(id) = row["id"].as_str() {
            measurements.insert(id.to_owned(), row.clone());
        }
    }
    let selected = state["endpoint"]["selected"]
        .as_str()
        .unwrap_or("unknown")
        .to_owned();
    let manual =
        !["auto", "auto-maxspeed", "auto-leastping", "unknown", ""].contains(&selected.as_str());
    let primary = state["endpoint"]["active"].clone();
    let mut active = Map::new();
    let mut routes = array(&state["endpoint"]["routes"]);
    for row in &mut routes {
        row["primary"] = json!(row["group"].as_str().or(row["balancer"].as_str()).map_or(
            row["role"] == "Main",
            |group| ["bez-de", "bez-all", "manual"].contains(&group)
        ));
        if let (Some(group), Some(tag)) = (
            row["group"].as_str().or(row["balancer"].as_str()),
            row["tag"].as_str(),
        ) {
            active.insert(group.to_owned(), json!(tag));
        }
    }
    // Older native observations used the role but omitted the group identifier.
    if active.is_empty() {
        for group in array(&config["routing"]["balancers"]) {
            let Some(name) = group["tag"].as_str() else {
                continue;
            };
            let role = if ["bez-de", "bez-all", "manual"].contains(&name) {
                "Main"
            } else {
                names.get(name).and_then(Value::as_str).unwrap_or(name)
            };
            if let Some(tag) = routes
                .iter()
                .find(|row| row["role"] == role)
                .and_then(|row| row["tag"].as_str())
            {
                active.insert(name.into(), json!(tag));
            }
        }
    }
    state["endpoint"]["mode"] = json!(if manual { "manual" } else { "auto" });
    state["endpoint"]["primary"] = primary;
    state["endpoint"]["active"] = Value::Object(active);
    state["endpoint"]["routes"] = json!(routes);
    state["endpoint"]["candidates"] = json!(candidates
        .iter()
        .filter_map(|row| row["id"].as_str())
        .collect::<Vec<_>>());
    let mut transports = Map::new();
    for outbound in array(&base["outbounds"]) {
        if let Some(tag) = outbound["tag"].as_str() {
            transports.insert(tag.into(),json!({"protocol":outbound["protocol"],"network":outbound["streamSettings"]["network"],"security":outbound["streamSettings"]["security"]}));
        }
    }
    state["endpoint"]["transports"] = Value::Object(transports);
    state["endpoint"]["labels"] = Value::Object(
        candidates
            .iter()
            .filter_map(|row| Some((row["id"].as_str()?.to_owned(), row.get("label")?.clone())))
            .collect(),
    );
    state["measurements"] = Value::Object(measurements);
    let connection = state["connection"].as_str().unwrap_or("unknown").to_owned();
    state["scope"] = json!(if connection == "local" {
        "local"
    } else if ["global", "vpn", "smart-dns"].contains(&connection.as_str())
        || crate::native_cli::state_dir().is_ok_and(|root| root.join("proxy-state").exists())
    {
        "global"
    } else {
        "local"
    });
    state["proxyMode"] = state["transport"].clone();
    state["activeProxy"] = if connection == "global" {
        state["transport"].clone()
    } else if connection == "vpn" {
        json!("vpn")
    } else if connection == "unknown" {
        Value::Null
    } else {
        json!("off")
    };
    for key in ["http", "socks"] {
        if let Some(value) = state["proxy"][key].as_str() {
            state["proxy"][key] = json!(value.split_once("://").map_or(value, |(_, tail)| tail));
        }
    }
    if connection == "global" {
        state["connection"] = state["transport"].clone();
    }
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
        Path::new("/Library/PrivilegedHelperTools/com.bezrabotnyi.bez").is_file(),
        crate::native_cli::native_runner().is_ok_and(|runner| runner.is_file()),
    );
    state["siteGroupNames"] = Value::Object(names);
    state["siteGroupStrategies"] = Value::Object(strategies);
    state["siteGroupEnabled"] = Value::Object(enabled);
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
    let summaries=runs.iter().map(|run|{
        let speed=array(&run["results"]).iter().filter(|row|row["speedMbps"].is_number()).count();
        json!({"id":run["id"],"source":run["source"],"startedAt":run["startedAt"],"finishedAt":run["finishedAt"],"completed":completed(run),
            "speedCount":speed,"speedTotal":speed,"network":network(run)})
    }).collect::<Vec<_>>();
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
    for run in runs.iter().rev().filter(|run| completed(run)) {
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
        "phase":progress["phase"],"done":progress["done"],"total":progress["total"],
        "runs":summaries,"archivedRuns":history["archivedRuns"],"days":days,"nextCheckAt":schedule["nextCheckAt"],"checkSchedule":schedule,"network":current,"networks":networks.values().collect::<Vec<_>>(),
        "selectedNetwork":filter,"selected":selected_id,"day":day_view,"finishedAt":selected["finishedAt"],
        "results":result_rows,"endpointMeasurements":measurements,"error":selected["error"],"historyImport":history["historyImport"]}),
    )
}
fn groups(config: &Value) -> BTreeMap<String, BTreeSet<String>> {
    let nodes = array(&config["outbounds"])
        .into_iter()
        .filter(|row| {
            matches!(
                row["protocol"].as_str(),
                Some("vless" | "hysteria" | "hysteria2")
            )
        })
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
fn metric(values: &[(f64, f64)], current: f64, speed: bool) -> Value {
    let samples = values.iter().map(|(_, value)| *value).collect::<Vec<_>>();
    let measured = values.iter().map(|(stamp, _)| *stamp).reduce(f64::max);
    let median = percentile(samples.clone(), 0.5);
    let tail = percentile(samples, if speed { 0.25 } else { 0.9 });
    json!({"median":median,"tail":tail,"score":median,"fresh":measured.is_some_and(|at|current-at<=1200.0),
        "ready":values.len()>=3,"lastMeasuredAt":measured,"samples":values.len()})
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
    let mut observed: BTreeMap<(String, String), Vec<(f64, Value)>> = BTreeMap::new();
    if key != "unknown" {
        for run in array(&history["runs"]).iter().filter(|run| {
            completed(run)
                && run["network"]["key"] == key
                && revision
                    .as_ref()
                    .is_some_and(|revision| run["configRevision"] == *revision)
        }) {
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
                            .push((at, row.clone()));
                    }
                }
            }
        }
    }
    let mut ranking = Map::new();
    for ((group, tag), rows) in observed {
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
        let weight = |at: f64| 2_f64.powf(-(current - at) / 3600.0);
        let total: f64 = rows.iter().map(|(at, _)| weight(*at)).sum();
        let succeeded: f64 = rows
            .iter()
            .filter(|(_, r)| successful(r))
            .map(|(at, _)| weight(*at))
            .sum();
        ranking.entry(group).or_insert_with(|| json!({}))[&tag] = json!({"endpoint":tag,"ping":metric(&ping,current,false),"speed":metric(&speed,current,true),
            "reliability":if total>0.0{Some(succeeded/total)}else{None},"samples":rows.len()});
    }
    let runtime = super::scheduler::payload();
    let state = &runtime["state"];
    json!({"network":network,"historyAvailable":true,"historyImport":history["historyImport"],"ranking":ranking,"rankingSource":if key=="unknown"{"unknown-network"}else{"history"},
        "decisions":if state["network"]["key"]==key{state["decisions"].clone()}else{json!({})},
        "decisionAt":state["lastCheck"],"decisionSource":"history","autoEnabled":runtime["enabled"],
        "autoChecking":runtime["running"],"autoStrategy":null,"probePlan":null,"activity24h":null})
}
pub(super) fn trend(target: &str) -> WebResponse {
    let q = match query(target) {
        Ok(value) => value,
        Err(_) => return super::action_error_response("invalid_value"),
    };
    let key = q.get("network").map(String::as_str).unwrap_or("unknown");
    let group = q.get("group").map(String::as_str).unwrap_or("");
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
    let revision = operations::config_revision();
    let mut ping = Vec::new();
    let mut speed = Vec::new();
    let mut reach = Vec::new();
    if key != "unknown" {
        for run in array(&history["runs"]).iter().filter(|run| {
            completed(run)
                && run["network"]["key"] == key
                && revision
                    .as_ref()
                    .is_some_and(|revision| run["configRevision"] == *revision)
        }) {
            for row in array(&run["results"]).iter().filter(|row| {
                row["endpoint"] == tag && row["group"].as_str().is_none_or(|value| value == group)
            }) {
                let Some(at) = sample_stamp(row, run).filter(|at| *at >= from && *at <= current)
                else {
                    continue;
                };
                reach.push(json!([at, successful(row)]));
                if successful(row) {
                    if let Some(value) = row["latencyMs"]
                        .as_f64()
                        .filter(|v| v.is_finite() && *v >= 0.0)
                    {
                        ping.push(json!([at, value]));
                    }
                    if let Some(value) = row["speedMbps"]
                        .as_f64()
                        .filter(|v| v.is_finite() && *v >= 0.0)
                    {
                        speed.push(json!([at, value]));
                    }
                }
            }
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
        json!({"networkKey":key,"group":group,"endpoint":tag,"from":from,"to":current,"ping":ping,"speed":speed,"reach":reach}),
    )
}
#[cfg(test)]
mod tests {
    use super::*;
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
        let (names, strategies, enabled) = group_metadata(&policy, &recommended);
        assert_eq!(names["bez-ai-us"], "Работа");
        assert_eq!(names["bez-telegram"], "Telegram");
        assert_eq!(names["bez-user-abcdef123456"], "Видео");
        assert_eq!(strategies["bez-ai-us"], "leastping");
        assert_eq!(enabled["bez-ai-us"], false);
        assert_eq!(enabled["bez-telegram"], false);
        assert_eq!(enabled["bez-user-abcdef123456"], true);
        assert!(!names.contains_key("bez-de"));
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
        assert_eq!(metric(&[], 100.0, true)["median"], Value::Null);
        assert_eq!(metric(&[(1.0, 5.0)], 2000.0, true)["fresh"], false);
    }
}

//! Read-only projection of verified routes and dated measurements for the tray.
use serde_json::{json, Value};

const MAX_GROUPS: usize = 27;
const MAX_CHOICES: usize = 64;
const LIVE_MAX_AGE_MS: u64 = 15_000;

fn text(value: &Value, limit: usize) -> Option<String> {
    let value = value.as_str()?;
    if value.is_empty() || value.len() > limit || value.chars().any(char::is_control) {
        None
    } else {
        Some(value.to_owned())
    }
}

fn label(value: &Value, fallback: &str) -> String {
    let clean: String = value
        .as_str()
        .unwrap_or(fallback)
        .chars()
        .filter(|ch| !ch.is_control())
        .take(96)
        .collect();
    if clean.trim().is_empty() {
        fallback.to_owned()
    } else {
        clean
    }
}

/// The diagnostic writer uses UTC RFC3339. Reject malformed/future dates rather
/// than silently presenting an undated or clock-skewed result as current.
fn timestamp_ms(stamp: &str) -> Option<u64> {
    if !stamp.is_ascii() {
        return None;
    }
    let stamp = stamp.strip_suffix('Z')?;
    if stamp.len() < 19
        || &stamp[4..5] != "-"
        || &stamp[7..8] != "-"
        || &stamp[10..11] != "T"
        || &stamp[13..14] != ":"
        || &stamp[16..17] != ":"
    {
        return None;
    }
    let number = |start, end| stamp.get(start..end)?.parse::<i64>().ok();
    let (year, month, day) = (number(0, 4)?, number(5, 7)?, number(8, 10)?);
    let (hour, minute, second) = (number(11, 13)?, number(14, 16)?, number(17, 19)?);
    if !(1970..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || !(0..24).contains(&hour)
        || !(0..60).contains(&minute)
        || !(0..60).contains(&second)
    {
        return None;
    }
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = match month {
        2 => {
            if leap {
                29
            } else {
                28
            }
        }
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    if !(1..=days).contains(&day) {
        return None;
    }
    let fraction = &stamp[19..];
    let millis = if fraction.is_empty() {
        0
    } else {
        let digits = fraction.strip_prefix('.')?;
        if digits.is_empty() || digits.len() > 9 || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let mut padded = digits.chars().take(3).collect::<String>();
        while padded.len() < 3 {
            padded.push('0');
        }
        padded.parse::<i64>().ok()?
    };
    // Inverse of operations::format_utc; this calculation has no timezone I/O.
    let adjusted_year = year - i64::from(month <= 2);
    let era = adjusted_year / 400;
    let yoe = adjusted_year - era * 400;
    let mp = month + if month > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    u64::try_from(((days * 24 + hour) * 60 + minute) * 60 * 1000 + second * 1000 + millis).ok()
}

fn measurement(
    candidate: &Value,
    value_key: &str,
    time_key: &str,
    now: u64,
) -> (Value, Value, Value) {
    let value = &candidate[value_key];
    let valid = value.as_f64().is_some_and(|number| {
        number.is_finite()
            && if value_key == "speedMbps" {
                number > 0.0
            } else {
                number >= 0.0
            }
    });
    let time = candidate[time_key]
        .as_str()
        .and_then(timestamp_ms)
        .filter(|time| *time <= now);
    match (valid, time) {
        (true, Some(time)) => (
            value.clone(),
            candidate[time_key].clone(),
            json!((now - time) / 1000),
        ),
        _ => (Value::Null, Value::Null, Value::Null),
    }
}

/// Where the last check of this server came out, never what its name promises.
/// A check under other settings or in another network speaks of another server.
fn observed_country(state: &Value, endpoint: &str) -> Option<String> {
    let checked = &state["autoHeal"]["state"];
    let same = |mine: &Value, theirs: &Value| mine.is_string() && mine == theirs;
    if !same(&state["configRevision"], &checked["configRevision"])
        || !same(&state["network"]["key"], &checked["network"]["key"])
    {
        return None;
    }
    let code = checked["checks"]
        .as_array()?
        .iter()
        .filter(|check| check["endpoint"] == endpoint && check["reachable"] == true)
        .find_map(|check| text(&check["egressCountry"], 2))?;
    let name = bez_platform::policy::server_name::country_name(&code);
    Some(name.map_or_else(|| code.to_ascii_uppercase(), str::to_owned))
}

fn route(row: &Value, state: &Value, now: u64) -> Option<Value> {
    let group = text(&row["group"], 128)?;
    let verified = row["verified"] == true && state["running"] == true;
    let endpoint = verified.then(|| text(&row["tag"], 256)).flatten();
    let candidate = endpoint
        .as_deref()
        .and_then(|endpoint| {
            state["endpoint"]["candidates"]
                .as_array()?
                .iter()
                .find(|row| row["id"] == endpoint)
        })
        .unwrap_or(&Value::Null);
    let (latency, latency_at, latency_age) = if candidate["reachable"] == false {
        (Value::Null, Value::Null, Value::Null)
    } else {
        measurement(candidate, "latencyMs", "checkedAt", now)
    };
    let (speed, speed_at, speed_age) = measurement(candidate, "speedMbps", "speedCheckedAt", now);
    let country = endpoint.as_deref().and_then(|endpoint| {
        if row["source"] == "guard-tcp" {
            let code = text(&row["country"], 2)?;
            Some(bez_platform::policy::server_name::country_name(&code).map_or(code, str::to_owned))
        } else {
            observed_country(state, endpoint)
        }
    });
    Some(
        json!({"group":group,"role":label(&row["role"], &group),"endpoint":endpoint,"routeSource":row["source"],
        "endpointLabel":text(&candidate["label"], 256),"verified":endpoint.is_some(),"exitCountry":country,
        "latencyMs":latency,"latencyMeasuredAt":latency_at,"latencyAgeSeconds":latency_age,
        "speedTestMbps":speed,"speedTestMeasuredAt":speed_at,"speedTestAgeSeconds":speed_age,
        "measurementSource":"endpoint-diagnostics","measurementScope":"endpoint"}),
    )
}

/// The route of a group of the list: an own group of the person has a longer
/// name in the engine.
fn route_of<'a>(group: &Value, routes: &'a [Value]) -> Option<&'a Value> {
    let id = group["id"].as_str()?;
    let own = format!("bez-user-{id}");
    routes.iter().find(|row| {
        row["group"] == id || row["group"] == own || id == "main" && row["role"] == "Main"
    })
}

/// A group with its choice: the server, the ones it may use, and the reason.
fn choosable(group: &Value, state: &Value, now: u64) -> Option<Value> {
    let id = text(&group["id"], 128)?;
    let routes = state["endpoint"]["routes"].as_array();
    let observed = route_of(group, routes.map_or(&[][..], Vec::as_slice));
    let listed = json!({"tag":group["active"],"verified":group["verified"]});
    let mut row = observed.unwrap_or(&listed).clone();
    row["group"] = json!(id);
    row["role"] = json!(label(&group["name"], &id));
    let mut row = route(&row, state, now)?;
    let candidates = state["endpoint"]["candidates"].as_array();
    let allowed = group["allowed"].as_array().into_iter().flatten();
    let choices = allowed
        .filter_map(|server| text(server, 256))
        .take(MAX_CHOICES)
        .map(|server| {
            let known = candidates
                .and_then(|rows| rows.iter().find(|row| row["id"] == server))
                .unwrap_or(&Value::Null);
            let latency = measurement(known, "latencyMs", "checkedAt", now).0;
            json!({"id":server,"label":label(&known["label"], ""),
                "latencyMs":latency,"reachable":known["reachable"].as_bool()})
        });
    row["choices"] = choices.collect();
    row["selected"] = json!(text(&group["selected"], 256));
    let carried = observed
        .and_then(|row| row["group"].as_str())
        .map(|tag| &state["autoHeal"]["state"]["homeGateway"]["groups"][tag])
        .filter(|held| held["carrier"] == "router" && state["running"] == true);
    let why = carried.map_or(&group["why"], |held| &held["why"]);
    row["atRouter"] = json!(carried.is_some());
    row["why"] = json!(text(&why["text"], 512));
    Some(row)
}

fn traffic_view(input: &Value, now: u64, running: bool) -> Value {
    let source = text(&input["source"], 96);
    let owned = input["scope"] == "client-process" && source.is_some() && running;
    let measured_at = input["measuredAtUnixMs"].as_u64().filter(|at| *at <= now);
    let age = measured_at.map(|at| now - at);
    let window = input["sampleSeconds"]
        .as_f64()
        .filter(|seconds| seconds.is_finite() && (0.25..=3.0).contains(seconds));
    let values_valid = window.is_some()
        && ["downloadBytesPerSecond", "uploadBytesPerSecond"]
            .iter()
            .all(|key| {
                input[key]
                    .as_f64()
                    .is_some_and(|number| number.is_finite() && number >= 0.0)
            });
    let status = if !owned {
        "unavailable"
    } else if input["status"] == "measured"
        && values_valid
        && age.is_some_and(|age| age <= LIVE_MAX_AGE_MS)
    {
        "measured"
    } else if input["status"] == "measured" && age.is_some_and(|age| age > LIVE_MAX_AGE_MS) {
        "stale"
    } else if input["status"] == "warming" {
        "warming"
    } else {
        "unavailable"
    };
    json!({"status":status,"scope":"client-process","source":if owned { source } else { None },
        "downloadBytesPerSecond":if status=="measured" { input["downloadBytesPerSecond"].clone() } else { Value::Null },
        "uploadBytesPerSecond":if status=="measured" { input["uploadBytesPerSecond"].clone() } else { Value::Null },
        "measuredAtUnixMs":if owned { measured_at } else { None },
        "ageSeconds":if owned { age.map(|age|age/1000) } else { None },
        "sampleSeconds":if owned { window } else { None }})
}

/// Projection only: measurements were already scoped to current config/network;
/// opening a menu neither selects a route nor launches a diagnostic probe.
pub(super) fn project(state: &Value, now_ms: u64, traffic: &Value) -> Value {
    let mut groups_seen = std::collections::BTreeSet::new();
    let endpoint = &state["endpoint"];
    let rows = |key: &str| endpoint[key].as_array().into_iter().flatten();
    let groups = rows("groups")
        .filter_map(|group| choosable(group, state, now_ms))
        .chain(
            // Without the list of groups there is nothing to choose, only to see.
            rows("routes")
                .filter(|_| rows("groups").next().is_none())
                .filter_map(|row| route(row, state, now_ms)),
        )
        .filter(|row| groups_seen.insert(row["group"].as_str().unwrap_or("").to_owned()))
        .take(MAX_GROUPS)
        .collect::<Vec<_>>();
    let active = if state["endpoint"]["activeVerified"] == true {
        groups.iter().find(|row| {
            (row["role"] == "Main" || row["group"] == "main")
                && row["verified"] == true
                && row["endpoint"] == state["endpoint"]["active"]
        })
    } else {
        None
    };
    json!({"routingMode":text(&state["routing"]["mode"], 64),
        "selectedEndpoint":text(&state["endpoint"]["selected"], 256),"observedAtUnixMs":now_ms,
        "active":active,"groups":groups,
        "traffic":traffic_view(traffic, now_ms, state["running"] == true)})
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_797_163_200_000; // 2026-12-13T12:00:00Z

    fn state() -> Value {
        json!({"running":true,"routing":{"mode":"smart"},"endpoint":{
            "selected":"auto-leastping","active":"fi-a","activeVerified":true,
            "routes":[{"group":"main","role":"Main","tag":"fi-a","verified":true},
                {"group":"ai","role":"AI","tag":"us-a","verified":true}],
            "candidates":[{"id":"fi-a","reachable":true,"latencyMs":42,"checkedAt":"2026-12-13T11:59:00Z",
                "speedMbps":12.5,"speedCheckedAt":"2026-12-13T11:00:00Z"},
                {"id":"us-a","reachable":true,"latencyMs":80,"checkedAt":"2026-12-13T11:58:00Z"}]}})
    }

    #[test]
    fn tray_projection_joins_only_actual_exit_and_preserves_metric_age() {
        let output = project(&state(), NOW, &Value::Null);
        assert_eq!(output["routingMode"], "smart");
        assert_eq!(output["selectedEndpoint"], "auto-leastping");
        assert_eq!(output["active"]["endpoint"], "fi-a");
        assert_eq!(output["active"]["latencyMs"], 42);
        assert_eq!(output["active"]["latencyAgeSeconds"], 60);
        assert_eq!(output["active"]["speedTestMbps"], 12.5);
        assert_eq!(output["active"]["speedTestAgeSeconds"], 3600);
        assert_eq!(output["groups"][1]["endpoint"], "us-a");
        assert_eq!(output["groups"][1]["latencyMs"], 80);
        assert!(output["groups"][1]["speedTestMbps"].is_null());
        assert_eq!(output["groups"][1]["measurementScope"], "endpoint");
        assert_eq!(output["traffic"]["status"], "unavailable");
        assert!(output["traffic"]["downloadBytesPerSecond"].is_null());
    }

    #[test]
    fn every_group_offers_its_own_servers_and_says_why() {
        let mut input = state();
        input["endpoint"]["candidates"][0]["label"] = json!("Finland");
        input["endpoint"]["routes"][1]["group"] = json!("bez-user-ai");
        input["endpoint"]["groups"] = json!([
            {"id":"main","name":"Основное","selected":"fi-a","active":"fi-a","verified":true,
                "allowed":["fi-a","us-a"],"why":{"code":"chosen","text":"Выбрано вручную"}},
            {"id":"ai","name":"ИИ","selected":"auto","allowed":["us-a"],"why":null},
            {"id":"tv","name":"Видео","selected":"auto","active":"us-a","verified":true,"allowed":[]}]);
        let output = project(&input, NOW, &Value::Null);
        let groups = output["groups"].as_array().unwrap();
        assert_eq!(output["active"]["group"], "main");
        assert_eq!(groups[0]["why"], "Выбрано вручную");
        assert_eq!(
            groups[0]["choices"][0],
            json!({"id":"fi-a","label":"Finland","latencyMs":42,"reachable":true})
        );
        assert_eq!(groups[1]["role"], "ИИ");
        assert_eq!(groups[1]["endpoint"], "us-a");
        assert_eq!(groups[1]["choices"].as_array().unwrap().len(), 1);
        assert_eq!(groups[2]["endpoint"], "us-a");
        assert_eq!(groups.len(), 3);
    }

    #[test]
    fn a_group_at_the_router_says_so_until_the_router_gives_it_back() {
        let mut input = state();
        input["endpoint"]["routes"][1] =
            json!({"group":"bez-user-ai","role":"ИИ","tag":null,"verified":false});
        input["endpoint"]["groups"] = json!([
            {"id":"main","name":"Основная","selected":"auto","allowed":["fi-a"],"why":null},
            {"id":"ai","name":"ИИ","selected":"auto","allowed":["us-a"],"why":{"text":"old"}}]);
        input["autoHeal"] = json!({"state":{"homeGateway":{"groups":{
            "main":{"carrier":"own","why":{"text":"own"}},
            "bez-user-ai":{"carrier":"router","why":{"text":"held"}}}}}});
        let groups = project(&input, NOW, &Value::Null)["groups"].clone();
        assert_eq!(groups[0]["atRouter"], false);
        assert_eq!(groups[1]["atRouter"], true);
        assert_eq!(groups[1]["why"], "held");
        input["running"] = json!(false);
        let groups = project(&input, NOW, &Value::Null)["groups"].clone();
        assert_eq!(groups[1]["atRouter"], false);
    }

    #[test]
    fn the_country_comes_from_a_check_and_not_from_the_name() {
        let mut input = state();
        assert!(project(&input, NOW, &Value::Null)["active"]["exitCountry"].is_null());
        input["configRevision"] = json!("now");
        input["network"] = json!({"key":"home"});
        input["autoHeal"] = json!({"state":{"configRevision":"now","network":{"key":"home"},"checks":[
            {"endpoint":"fi-a","reachable":false,"egressCountry":"RU"},
            {"endpoint":"fi-a","reachable":true,"egressCountry":"SE"},
            {"endpoint":"us-a","reachable":true,"egressCountry":"XK"}]}});
        let output = project(&input, NOW, &Value::Null);
        assert_eq!(output["active"]["exitCountry"], "Швеция");
        assert_eq!(output["groups"][1]["exitCountry"], "XK");
        for place in ["/autoHeal/state/configRevision", "/network/key"] {
            let mut other = input.clone();
            *other.pointer_mut(place).unwrap() = json!("other");
            let output = project(&other, NOW, &Value::Null);
            assert!(output["active"]["exitCountry"].is_null(), "{place}");
        }
    }

    #[test]
    fn tray_projection_does_not_promote_configured_or_unverified_routes() {
        let mut input = state();
        input["endpoint"]["activeVerified"] = json!(false);
        input["endpoint"]["routes"][0]["verified"] = json!(false);
        let output = project(&input, NOW, &Value::Null);
        assert!(output["active"].is_null());
        assert_eq!(output["groups"][0]["role"], "Main");
        assert_eq!(output["groups"][0]["verified"], false);
        assert!(output["groups"][0]["endpoint"].is_null());
        assert!(output["groups"][0]["latencyMs"].is_null());
        input["running"] = json!(false);
        assert!(project(&input, NOW, &Value::Null)["active"].is_null());
    }

    #[test]
    fn tray_projection_missing_or_future_timestamps_never_look_current() {
        let mut input = state();
        input["endpoint"]["candidates"][0]["checkedAt"] = Value::Null;
        input["endpoint"]["candidates"][0]["speedCheckedAt"] = json!("2026-12-14T12:00:00Z");
        let output = project(&input, NOW, &Value::Null);
        assert!(output["active"]["latencyMs"].is_null());
        assert!(output["active"]["speedTestMbps"].is_null());
        assert!(output["active"]["latencyAgeSeconds"].is_null());
        assert!(output["active"]["speedTestAgeSeconds"].is_null());
    }

    #[test]
    fn tray_projection_live_rates_require_a_recent_owned_scope() {
        let traffic = json!({"status":"measured","downloadBytesPerSecond":0,"uploadBytesPerSecond":32,
            "measuredAtUnixMs":NOW-2000,"source":"macos-nettop","scope":"client-process","sampleSeconds":1});
        let output = project(&state(), NOW, &traffic);
        assert_eq!(output["traffic"]["downloadBytesPerSecond"], 0);
        assert_eq!(output["traffic"]["uploadBytesPerSecond"], 32);
        assert_eq!(output["traffic"]["ageSeconds"], 2);
        let expired = project(&state(), NOW + 30_000, &traffic);
        assert_eq!(expired["traffic"]["status"], "stale");
        assert!(expired["traffic"]["downloadBytesPerSecond"].is_null());
        let mut other = traffic.clone();
        other["scope"] = json!("whole-device");
        assert_eq!(
            project(&state(), NOW, &other)["traffic"]["status"],
            "unavailable"
        );
    }

    #[test]
    fn tray_projection_shared_exit_metrics_stay_endpoint_scoped() {
        let mut input = state();
        input["endpoint"]["routes"][1]["tag"] = json!("fi-a");
        let output = project(&input, NOW, &Value::Null);
        assert_eq!(
            output["groups"][0]["latencyMs"],
            output["groups"][1]["latencyMs"]
        );
        for row in output["groups"].as_array().unwrap() {
            assert_eq!(row["measurementScope"], "endpoint");
            assert!(row.get("downloadBytesPerSecond").is_none());
        }
    }

    #[test]
    fn tray_projection_is_bounded_and_sanitizes_group_labels() {
        let mut input = state();
        input["endpoint"]["routes"] = json!((0..40)
            .map(|id| json!({"group":format!("group-{id}"),
            "role":"name\n\t\u{0}bad", "tag":"fi-a","verified":true}))
            .collect::<Vec<_>>());
        let output = project(&input, NOW, &Value::Null);
        assert_eq!(output["groups"].as_array().unwrap().len(), 27);
        assert_eq!(output["groups"][0]["role"], "namebad");
    }
    #[test]
    fn tray_projection_utc_age_rejects_bad_calendar_and_handles_fraction() {
        assert_eq!(timestamp_ms("2026-12-13T12:00:00Z"), Some(NOW));
        assert_eq!(timestamp_ms("2026-12-13T12:00:00.125Z"), Some(NOW + 125));
        assert!(timestamp_ms("2025-02-29T12:00:00Z").is_none());
        assert!(timestamp_ms("2026-12-13T25:00:00Z").is_none());
        assert!(timestamp_ms("2026-12-13T12:00:00+03:00").is_none());
        assert!(timestamp_ms("2026-12-13T12:00:00.Z").is_none());
    }
    #[test]
    fn tray_projection_round_trips_through_the_actual_desktop_wire_model() {
        let traffic = json!({"status":"measured","downloadBytesPerSecond":4096.0,"uploadBytesPerSecond":0.0,
            "measuredAtUnixMs":NOW-1000,"sampleSeconds":1.0,"source":"macos-nettop","scope":"client-process"});
        let mut input = state();
        input["endpoint"]["routes"].as_array_mut().unwrap().insert(
            0,
            json!({
            "role":"Claude","group":"bez-user-claude","source":"guard-tcp","country":"FI",
            "tag":"fi-a","verified":true}),
        );
        input["autoHeal"] = json!({"decisions":{"main":{"status":"pending","candidate":"de"}}});
        let projected = project(&input, NOW, &traffic);
        let wire = json!({"schema":"bez.desktop.state.v1","contractVersion":1,"clientVersion":"test",
            "connection":"local","statusLabel":"BezVPN: local","connectionStatus":"Local","menu":[],"trayStatus":projected});
        let decoded = bez_platform::ui::tray::DesktopTraySnapshot::from_value(wire)
            .expect("backend projection follows the actual tray contract");
        let tray = decoded.tray_status.unwrap();
        let main = tray.active.unwrap();
        assert_eq!(main.endpoint.as_deref(), Some("fi-a"));
        assert_eq!(main.role, "Main");
        assert_eq!(tray.groups.len(), 3);
        assert_eq!(tray.groups[0].route_source.as_deref(), Some("guard-tcp"));
        assert_eq!(tray.groups[0].exit_country.as_deref(), Some("Финляндия"));
        assert_eq!(tray.traffic.download_bytes_per_second, Some(4096.0));
        assert_eq!(tray.traffic.upload_bytes_per_second, Some(0.0));
        assert_eq!(tray.traffic.sample_seconds, Some(1.0));
        assert_eq!(tray.traffic.age_seconds, Some(1));
    }
}

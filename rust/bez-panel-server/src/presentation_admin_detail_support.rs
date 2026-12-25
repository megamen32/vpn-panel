//! Admin detail diagnostic/support card. Pure rendering only; no action dispatch.
use crate::presentation_shell::html_text as esc;
use serde_json::Value;
pub struct DeviceRow<'a> {
    pub installation: &'a str,
    pub state: &'a Value,
    pub last_seen_iso: &'a str,
    pub online: bool,
}
pub struct ReportRow<'a> {
    pub installation: &'a str,
    pub checked_at_iso: &'a str,
    pub strategy: &'a str,
    pub samples: &'a Value,
}
pub struct LastAction<'a> {
    pub action: &'a str,
    pub result: Option<&'a str>,
    pub expired: bool,
    pub claimed: bool,
}
pub struct SupportRow<'a> {
    pub installation: &'a str,
    pub device_id: &'a str,
    pub state: &'a Value,
    pub available: bool,
    pub consent_until_iso: Option<&'a str>,
    pub last: Option<LastAction<'a>>,
}
pub struct Reports<'a> {
    pub devices: &'a [DeviceRow<'a>],
    pub reports: &'a [ReportRow<'a>],
    pub support: &'a [SupportRow<'a>],
}
struct State<'a> {
    platform: &'a str,
    version: &'a str,
    profile: &'a str,
    connection: &'a str,
    running: bool,
    strategy: &'a str,
    diagnostics: &'a str,
    routes: Vec<(&'a str, &'a str)>,
}
fn strict(v: &Value, keys: &[&str]) -> bool {
    v.as_object()
        .is_some_and(|o| o.keys().all(|k| keys.contains(&k.as_str())))
}
fn member<'a>(v: &'a Value, key: &str, choices: &[&str]) -> Option<&'a str> {
    v.get(key)?.as_str().filter(|s| choices.contains(s))
}
fn route_id(s: &str) -> bool {
    (1..=96).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}
fn state<'a>(v: &'a Value, valid_datetime: &impl Fn(&str) -> bool) -> Option<State<'a>> {
    if !strict(
        v,
        &[
            "platform",
            "version",
            "running",
            "profile",
            "connection",
            "strategy",
            "activeRoutes",
            "diagnostics",
        ],
    ) {
        return None;
    }
    let platform = member(v, "platform", &["macos", "windows"])?;
    let version = v.get("version")?.as_str()?;
    let segments: Vec<_> = version.split('.').collect();
    if !(2..=4).contains(&segments.len())
        || segments
            .iter()
            .any(|s| s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    let profile = member(
        v,
        "profile",
        &[
            "smart",
            "all",
            "ru",
            "custom",
            "full",
            "except-ru",
            "unknown",
        ],
    )?;
    let connection = member(
        v,
        "connection",
        &[
            "local",
            "http",
            "socks",
            "vpn",
            "smart-dns",
            "off",
            "global",
            "unknown",
        ],
    )?;
    let running = v.get("running")?.as_bool()?;
    let strategy = if v.get("strategy").is_some() {
        member(
            v,
            "strategy",
            &["leastping", "maxspeed", "manual", "unknown"],
        )?
    } else {
        "unknown"
    };
    let mut routes = Vec::new();
    if let Some(raw) = v.get("activeRoutes") {
        let arr = raw.as_array()?;
        if arr.len() > 24 {
            return None;
        }
        for r in arr {
            if !strict(r, &["group", "endpoint"]) {
                return None;
            }
            let group = r.get("group")?.as_str().filter(|s| route_id(s))?;
            let endpoint = r.get("endpoint")?.as_str().filter(|s| route_id(s))?;
            routes.push((group, endpoint));
        }
    }
    let diagnostics = if let Some(d) = v.get("diagnostics") {
        if !strict(d, &["status", "lastCheck"]) {
            return None;
        }
        let t = d.get("lastCheck")?;
        if !t.is_null() && !t.as_str().is_some_and(valid_datetime) {
            return None;
        }
        member(
            d,
            "status",
            &[
                "healthy",
                "degraded",
                "unavailable",
                "error",
                "unknown",
                "disabled",
                "stopped",
                "manual",
            ],
        )?
    } else {
        "unknown"
    };
    Some(State {
        platform,
        version,
        profile,
        connection,
        running,
        strategy,
        diagnostics,
        routes,
    })
}
fn short(s: &str) -> String {
    esc(&s.chars().take(8).collect::<String>())
}
fn decimal_id(s: &str) -> bool {
    (1..=19).contains(&s.len())
        && !s.starts_with('0')
        && s.bytes().all(|b| b.is_ascii_digit())
        && s.parse::<i64>().is_ok_and(|n| n > 0)
}
fn dev_id(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}
const ACTIONS: &[(&str, &str, bool)] = &[
    ("check", "Check routes", true),
    ("repair", "Set up automatically", true),
    ("update", "Update configuration", true),
    ("connection-http", "Global HTTP", true),
    ("connection-socks", "Global SOCKS", false),
    ("connection-smart-dns", "Smart DNS", false),
    ("connection-vpn", "VPN", false),
    ("profile-smart", "Smart profile", true),
    ("profile-full", "Full profile", true),
    ("auto-speed", "Auto Speed", false),
    ("auto-ping", "Auto Ping", false),
];
fn js_string(v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        Value::Array(a) => a.iter().map(js_string).collect::<Vec<_>>().join(","),
        Value::Object(_) => "[object Object]".into(),
        _ => v.to_string(),
    }
}
fn fixed1(v: f64) -> String {
    let a = v.abs();
    if a >= 1e21 {
        let s = format!("{v:e}");
        let (m, e) = s.split_once('e').unwrap();
        return if e.starts_with('-') {
            s
        } else {
            format!("{m}e+{e}")
        };
    }
    let bits = a.to_bits();
    let exp = ((bits >> 52) & 2047) as i32;
    let fraction = bits & ((1u64 << 52) - 1);
    let (mant, power) = if exp == 0 {
        (fraction, -1074)
    } else {
        (fraction | (1u64 << 52), exp - 1023 - 52)
    };
    let scaled = u128::from(mant) * 10;
    let rounded = if power >= 0 {
        scaled << power
    } else {
        let shift = (-power) as u32;
        if shift >= 128 {
            0
        } else {
            let q = scaled >> shift;
            let mask = (1u128 << shift) - 1;
            q + u128::from((scaled & mask) >= (1u128 << (shift - 1)))
        }
    };
    format!(
        "{}{}.{}",
        if v < 0.0 { "-" } else { "" },
        rounded / 10,
        rounded % 10
    )
}
fn metric(v: &Value, unit: &str) -> String {
    v.as_f64()
        .filter(|n| n.is_finite())
        .map(|n| format!("{} {unit}", fixed1(n)))
        .unwrap_or_else(|| "not measured".into())
}
fn fallback(s: String, f: &str) -> String {
    if s.is_empty() {
        format!("<p>{f}</p>")
    } else {
        s
    }
}
pub fn support_card(
    account: &str,
    data: Option<Reports<'_>>,
    valid_datetime: impl Fn(&str) -> bool,
) -> String {
    let Some(data) = data else {
        return String::new();
    };
    let mut devices = String::new();
    for row in data.devices {
        let Some(s) = state(row.state, &valid_datetime) else {
            continue;
        };
        let routes = s
            .routes
            .iter()
            .map(|(g, e)| format!("<div>{}: {}</div>", esc(g), esc(e)))
            .collect::<String>();
        devices.push_str(&format!("<div class=\"link-item\"><strong>{} · {}</strong><p>{} · {} / {} · {}</p><p>{} · {}</p><p>Strategy: {} · Diagnostics: {}</p>{routes}</div>",esc(s.platform),short(row.installation),esc(s.version),esc(s.profile),esc(s.connection),if s.running{"Xray running"}else{"Xray stopped"},if row.online{"Recent heartbeat"}else{"No recent data"},esc(row.last_seen_iso),esc(s.strategy),esc(s.diagnostics)));
    }
    let mut reports = String::new();
    for row in data.reports {
        let samples = row
            .samples
            .as_array()
            .into_iter()
            .flatten()
            .take(128)
            .map(|s| {
                format!(
                    "<tr><td>{} / {}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                    esc(&js_string(&s["group"])),
                    esc(&js_string(&s["endpoint"])),
                    metric(&s["latencyMs"], "ms"),
                    metric(&s["speedMbps"], "Mbps"),
                    if s["reachable"].as_bool() == Some(true) {
                        "Yes"
                    } else {
                        "No"
                    }
                )
            })
            .collect::<String>();
        reports.push_str(&format!("<div class=\"link-item\"><strong>Device {}</strong><p>{} · {}</p><table><thead><tr><th>Group / route</th><th>Latency</th><th>Speed</th><th>Response</th></tr></thead><tbody>{samples}</tbody></table></div>",short(row.installation),esc(row.checked_at_iso),esc(row.strategy)));
    }
    let mut support = String::new();
    for row in data.support {
        let s = state(row.state, &valid_datetime);
        let (platform, version, profile, connection) = s
            .as_ref()
            .map(|v| (v.platform, v.version, v.profile, v.connection))
            .unwrap_or(("", "", "", ""));
        let consent = if row.available {
            format!(
                "Remote support allowed until {}",
                esc(row.consent_until_iso.unwrap_or(""))
            )
        } else {
            "Remote support unavailable".into()
        };
        let last = row
            .last
            .as_ref()
            .map(|r| {
                format!(
                    "<p>Last action: {} · {}</p>",
                    esc(r.action),
                    esc(r.result.filter(|s| !s.is_empty()).unwrap_or(if r.expired {
                        "expired, result unknown"
                    } else if r.claimed {
                        "accepted by client"
                    } else {
                        "pending"
                    }))
                )
            })
            .unwrap_or_default();
        let form = if row.available && decimal_id(account) && dev_id(row.device_id) {
            let opts = s
                .as_ref()
                .map(|s| {
                    ACTIONS
                        .iter()
                        .filter(|(_, _, win)| s.platform == "macos" || *win)
                        .map(|(id, label, _)| {
                            format!("<option value=\"{id}\">{}</option>", esc(label))
                        })
                        .collect::<String>()
                })
                .unwrap_or_default();
            format!("<form method=\"post\" action=\"/api/admin/users/{}/bez-support/{}\"><select name=\"action\">{opts}</select> <button class=\"btn btn-primary btn-sm\" type=\"submit\">Send action</button></form>",esc(account),esc(row.device_id))
        } else {
            String::new()
        };
        support.push_str(&format!("<div class=\"link-item\"><strong>Device {}</strong><p>{} · {} · {} / {}</p><p>{consent}</p>{last}{form}</div>",short(row.installation),esc(platform),esc(version),esc(profile),esc(connection)));
    }
    format!("<div class=\"card\"><div class=\"card-header\"><h3>Bez diagnostics and support</h3></div><p>Results of recent local checks, not browsing history. The last report time does not indicate that a device is online.</p>{}{}<h4>Remote support</h4><p>Requires local consent from the device owner. Only built-in Bez operations are allowed.</p>{}</div>",fallback(devices,"No recent device status."),fallback(reports,"No reports yet, or telemetry is disabled."),fallback(support,"No active support sessions."))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fixed_decimal_matches_js() {
        for (n, want) in [
            (1.25, "1.3"),
            (2.55, "2.5"),
            (-1.25, "-1.3"),
            (-0.01, "-0.0"),
            (-0.0, "0.0"),
            (1e21, "1e+21"),
        ] {
            assert_eq!(fixed1(n), want)
        }
    }
    #[test]
    fn actual_node_device_state_validation() {
        let raw: Value = serde_json::from_str(include_str!(
            "../tests/fixtures/admin-detail-support-oracle.json"
        ))
        .unwrap();
        for case in raw["states"].as_array().unwrap() {
            assert_eq!(
                state(&case["state"], &|s| matches!(
                    s,
                    "2026-01-02T03:04:05.000Z" | "2026-01-02T04:00:00.000Z"
                ))
                .is_some(),
                case["valid"].as_bool().unwrap()
            );
        }
    }
}

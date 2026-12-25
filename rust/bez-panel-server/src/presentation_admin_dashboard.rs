//! Pure dashboard projection of admitted legacy admin DTOs and explicit clock/nonces.
use super::{
    account::initials,
    admin_detail_frame::{
        endpoint_checkboxes, fill, flag, health_status, time_ago, EndpointView, HealthView,
        SiteView,
    },
    admin_tests_chrome::admin_dashboard_layout,
};
use crate::{
    admin_user_detail_display::legacy_token_links,
    presentation_shell::{html_text as esc, page},
};
use serde_json::Value;
use std::collections::HashMap;
macro_rules! asset {
    ($n:literal) => {
        include_str!(concat!("presentation_assets/admin-dashboard-", $n, ".html"))
    };
}
fn s<'a>(v: &'a Value, k: &str) -> Option<&'a str> {
    v.get(k)?.as_str()
}
fn boolv(v: &Value, k: &str) -> Option<bool> {
    v.get(k)?.as_bool()
}
fn number(v: &Value, k: &str) -> Option<u32> {
    v.get(k)?.as_u64()?.try_into().ok()
}
fn arr<'a>(v: &'a Value, k: &str) -> Option<&'a [Value]> {
    Some(v.get(k)?.as_array()?.as_slice())
}
fn optional_i32(v: &Value, k: &str) -> Option<Option<i32>> {
    let x = v.get(k)?;
    if x.is_null() {
        Some(None)
    } else {
        Some(Some(x.as_i64()?.try_into().ok()?))
    }
}
fn endpoint(x: &Value) -> Option<EndpointView<'_>> {
    Some(EndpointView {
        id: s(x, "id")?,
        label: s(x, "label")?,
        kind: s(x, "kind")?,
        enabled: boolv(x, "enabled")?,
    })
}
fn sites(x: &Value) -> Option<Vec<SiteView<'_>>> {
    arr(x, "sites")?
        .iter()
        .map(|v| {
            Some(SiteView {
                label: s(v, "label")?,
                code: s(v, "code"),
                ms: v["ms"].as_i64().and_then(|n| n.try_into().ok()),
                ok: boolv(v, "ok")?,
            })
        })
        .collect()
}
fn health<'a>(x: &'a Value, sites: &'a [SiteView<'a>]) -> Option<HealthView<'a>> {
    let checked = s(x, "checked_at").and_then(timestamp);
    Some(HealthView {
        endpoint_id: s(x, "endpoint_id")?,
        latency: optional_i32(x, "latency_ms")?,
        passed: number(x, "pass_count")?,
        failed: number(x, "fail_count")?,
        checked_at_ms: checked,
        legacy_checked_at_ms: checked.map(|t| t.div_euclid(1000) * 1000),
        sites,
    })
}
fn counts(h: Option<&HealthView<'_>>) -> (u64, u64) {
    h.map(|h| {
        (
            u64::from(h.passed),
            u64::from(h.passed) + u64::from(h.failed),
        )
    })
    .unwrap_or((0, 0))
}
fn pct(n: u64, d: u64) -> String {
    if d == 0 {
        "0".into()
    } else {
        ((n as f64 / d as f64) * 100.0).round().to_string()
    }
}
fn route_map(
    endpoints: &[EndpointView<'_>],
    map: &HashMap<&str, &HealthView<'_>>,
    products: &[&str],
    now: i64,
) -> String {
    let rows = endpoints
        .iter()
        .filter(|e| products.contains(&e.id) || e.kind == "relay")
        .map(|e| {
            let h = map.get(e.id).copied();
            let (passed, total) = counts(h);
            let ratio = pct(passed, total);
            let (class, label) = match health_status(h, now) {
                Some(true) => ("", "Ready"),
                Some(false) => ("fail", "Needs attention"),
                None => ("unknown", "Not checked"),
            };
            let check = if total > 0 {
                format!("{passed}/{total} checks")
            } else {
                "No evidence yet".into()
            };
            let percent = if total > 0 {
                format!("{ratio}%")
            } else {
                "—".into()
            };
            fill(
                asset!("route-item"),
                &[
                    class,
                    &esc(e.id),
                    if class.is_empty() { "ready" } else { class },
                    flag(e.id),
                    &esc(e.label),
                    &esc(e.kind),
                    label,
                    &format!("{passed} of {total} checks passed"),
                    &ratio,
                    &check,
                    &percent,
                ],
            )
        })
        .collect::<String>();
    if rows.is_empty() {
        asset!("route-empty").into()
    } else {
        fill(asset!("route-outer"), &[&rows])
    }
}
fn health_grid(
    endpoints: &[EndpointView<'_>],
    map: &HashMap<&str, &HealthView<'_>>,
    raw: &HashMap<&str, &Value>,
    now: i64,
) -> Option<String> {
    let mut rows = String::new();
    for e in endpoints {
        let h = map.get(e.id).copied();
        let status = match health_status(h, now) {
            Some(true) => "alive",
            Some(false) => "dead",
            None => "unknown",
        };
        let (metrics, sites, checked) = if let Some(h) = h {
            let lat = h
                .latency
                .map(|n| format!("{n}ms"))
                .unwrap_or_else(|| "—".into());
            let class = match h.latency {
                None => "",
                Some(n) if n < 100 => "green",
                Some(n) if n < 300 => "blue",
                _ => "red",
            };
            let speed = raw.get(e.id)?.get("speed_mbps")?;
            let speed = if speed.is_null() {
                "—".into()
            } else if let Some(v) = speed.as_str() {
                if v.parse::<f64>().ok().filter(|x| x.is_finite()).is_none() {
                    return None;
                }
                format!("{v} Mbps")
            } else {
                format!("{} Mbps", speed.as_f64()?)
            };
            let (p, t) = counts(Some(h));
            let metrics = fill(
                asset!("health-metrics"),
                &[class, &lat, &esc(&speed), &p.to_string(), &t.to_string()],
            );
            let sites = if h.sites.is_empty() {
                String::new()
            } else {
                let v = h
                    .sites
                    .iter()
                    .map(|s| {
                        fill(
                            asset!("health-site"),
                            &[if s.ok { "ok" } else { "fail" }, &esc(s.label)],
                        )
                    })
                    .collect::<String>();
                fill(asset!("health-sites"), &[&v])
            };
            (
                metrics,
                sites,
                fill(asset!("health-checked"), &[&time_ago(now, h.checked_at_ms)]),
            )
        } else {
            (
                asset!("health-no-metrics").to_owned(),
                String::new(),
                String::new(),
            )
        };
        rows.push_str(&fill(
            asset!("health-item"),
            &[
                status,
                flag(e.id),
                &esc(e.label),
                if e.enabled {
                    "tag-success"
                } else {
                    "tag-error"
                },
                if e.enabled { "ENABLED" } else { "DISABLED" },
                &metrics,
                &sites,
                &checked,
            ],
        ));
    }
    Some(fill(asset!("health-grid"), &[&rows]))
}

fn timestamp(v: &str) -> Option<i64> {
    use crate::{
        smart_dns_page_clock::RuntimeRestrictedSyntax,
        smart_dns_restricted_status::RestrictedStatusSyntax,
    };
    RuntimeRestrictedSyntax.timestamp_ms(v)
}
fn user_row(
    u: &Value,
    products: &[&str],
    map: &HashMap<&str, &HealthView<'_>>,
    base: &str,
    now: i64,
    nonces: &mut impl Iterator<Item = [u8; 16]>,
) -> Option<String> {
    let id = s(u, "account_id")?;
    let active = boolv(u, "enabled")? && boolv(u, "client_enabled")?;
    let dns_on = s(u, "smart_dns_client_id").is_some_and(|s| !s.is_empty())
        && boolv(u, "smart_dns_enabled") == Some(true);
    let title = if dns_on {
        fill(asset!("dns-title"), &[&esc(s(u, "smart_dns_client_id")?)])
    } else {
        "Smart DNS is not enabled for this account".into()
    };
    let dns = fill(
        asset!("dns-tag"),
        &[
            if dns_on { "tag-success" } else { "tag-neutral" },
            &title,
            if dns_on { "on" } else { "off" },
        ],
    );
    let status = fill(
        asset!("status-line"),
        &[
            if active { "tag-success" } else { "tag-warning" },
            if active { "Active" } else { "Paused" },
            &dns,
        ],
    );
    let mut tags = String::new();
    for p in arr(u, "profiles")? {
        let p = p.as_str()?;
        if !products.contains(&p) {
            continue;
        }
        let h = map.get(p).copied();
        let (class, label) = match health_status(h, now) {
            Some(true) => ("tag-success", "works"),
            Some(false) => ("tag-error", "fails"),
            None => (
                "tag-neutral",
                if h.is_some() {
                    "check outdated"
                } else {
                    "not checked"
                },
            ),
        };
        let title = h
            .and_then(|h| h.checked_at_ms)
            .map(|t| format!("Last check: {}", time_ago(now, Some(t))))
            .unwrap_or_else(|| "Not checked yet".into());
        let flag = flag(p);
        let f = if flag.is_empty() {
            String::new()
        } else {
            format!("{flag} ")
        };
        tags.push_str(&fill(
            asset!("user-endpoint-tag"),
            &[class, &esc(&title), &f, &esc(p), label],
        ));
    }
    let count = number(u, "device_count")?;
    let happ = u.get("happ_status")?;
    let (device, happ) = if happ.is_null() {
        (String::new(), String::new())
    } else {
        let device = if count > 0 {
            fill(
                asset!("user-device-count"),
                &[&count.to_string(), if count == 1 { "" } else { "s" }],
            )
        } else {
            asset!("user-device-zero").into()
        };
        (
            device,
            fill(
                asset!("user-happ"),
                &[if happ.as_i64()? == 10 {
                    "tag-success"
                } else {
                    "tag-error"
                }],
            ),
        )
    };
    let (mut sub, mut mac, mut xray, mut win, mut qr) = (
        String::new(),
        String::new(),
        String::new(),
        String::new(),
        String::new(),
    );
    if let Some(t) = s(u, "token").filter(|s| !s.is_empty()) {
        let links = legacy_token_links(
            base,
            id,
            t,
            u64::try_from(now.div_euclid(1000)).ok()?,
            nonces.next()?,
        )?;
        sub = fill(
            asset!("user-sub"),
            &[&esc(&links.subscription), &esc(&links.managed_v2box)],
        );
        mac = fill(asset!("user-mac"), &[&esc(&links.legacy_macos)]);
        xray = fill(asset!("user-xray"), &[&esc(&links.xray_macos)]);
        win = fill(asset!("user-win"), &[&esc(&links.legacy_windows)]);
        qr = fill(asset!("user-qr"), &[&esc(t)]);
    }
    let name = s(u, "display_name")?;
    Some(fill(
        asset!("user-row"),
        &[
            &esc(&initials(name)),
            &esc(name),
            &esc(s(u, "login")?),
            &status,
            &happ,
            &device,
            &tags,
            &esc(id),
            &sub,
            &mac,
            &xray,
            &win,
            &qr,
        ],
    ))
}
const QR: &str = r#"<div id="qr-overlay" class="modal-overlay" onclick="closeQr()"><div class="modal-box" onclick="event.stopPropagation()"><img id="qr-img" width="320" height="320" alt="QR"><button class="btn btn-secondary" onclick="closeQr()" style="margin-top:12px">Close</button></div></div>"#;
pub fn admin_dashboard_html(
    input: &Value,
    products: &[String],
    now: i64,
    nonces: &[[u8; 16]],
) -> Option<String> {
    let products = products.iter().map(String::as_str).collect::<Vec<_>>();
    let base = s(input, "baseUrl")?;
    let users = arr(input, "users")?;
    let endpoints = arr(input, "endpoints")?
        .iter()
        .map(endpoint)
        .collect::<Option<Vec<_>>>()?;
    let raw = arr(input, "health")?;
    let site_rows = raw.iter().map(sites).collect::<Option<Vec<_>>>()?;
    let health = raw
        .iter()
        .zip(&site_rows)
        .map(|(x, sites)| health(x, sites))
        .collect::<Option<Vec<_>>>()?;
    let map: HashMap<_, _> = health.iter().map(|h| (h.endpoint_id, h)).collect();
    let raw_map: HashMap<_, _> = health
        .iter()
        .zip(raw)
        .map(|(h, x)| (h.endpoint_id, x))
        .collect();
    let total = endpoints.len();
    let enabled = endpoints.iter().filter(|e| e.enabled).count();
    let total_users = users.len();
    let active = users
        .iter()
        .filter(|u| boolv(u, "enabled") == Some(true) && boolv(u, "client_enabled") == Some(true))
        .count();
    let linked = users.iter().filter(|u| !u["happ_status"].is_null()).count();
    let healthy = health
        .iter()
        .filter(|h| h.failed == 0 && h.passed > 0)
        .count();
    let checked = health.len();
    let (tone, state) = if checked == 0 {
        ("muted", "No checks yet".into())
    } else if healthy == total {
        ("", "All lanes clear".into())
    } else {
        ("warn", format!("{healthy} of {total} lanes clear"))
    };
    let signal = pct(healthy as u64, total as u64);
    let caption = if checked > 0 {
        format!("{healthy} healthy of {total} catalog lanes")
    } else {
        "Run a check to create the first signal".into()
    };
    let devices = input["totalDevices"].as_u64()?;
    let devices_html = if devices > 0 || linked > 0 {
        fill(
            asset!("devices"),
            &[
                if devices > 0 { "blue" } else { "" },
                &devices.to_string(),
                &linked.to_string(),
            ],
        )
    } else {
        String::new()
    };
    let desync = &input["desync"];
    let running = boolv(desync, "serviceRunning") == Some(true);
    let (class, value) = if desync.is_null() {
        ("", "unknown")
    } else if running {
        ("green", "on")
    } else {
        ("red", "off")
    };
    let domains = desync["scopeConfig"]["domains"]
        .as_array()
        .map(Vec::len)
        .unwrap_or(0);
    let cache_check = s(desync, "checkedAt")
        .filter(|s| !s.is_empty())
        .map(|s| {
            fill(
                asset!("desync-checked"),
                &[&esc(&s
                    .chars()
                    .take(16)
                    .collect::<String>()
                    .replacen('T', " ", 1))],
            )
        })
        .unwrap_or_default();
    let latest = health
        .first()
        .map(|h| time_ago(now, h.checked_at_ms))
        .unwrap_or_else(|| "Never".into());
    let geo = &input["geoAuto"];
    let freshness = s(geo, "freshness").unwrap_or("Статус ещё не загружен");
    let mut geo_html = String::new();
    if let Some(groups) = geo["groups"].as_array() {
        for g in groups {
            let id = s(g, "id")?;
            if !matches!(id, "US" | "DE" | "FI" | "WORLD") {
                return None;
            }
            geo_html.push_str(&fill(
                asset!("geo-group"),
                &[
                    id,
                    &esc(s(g, "label")?),
                    &esc(s(g, "state")?),
                    &esc(s(g, "selected")?),
                    &esc(s(g, "latency")?),
                    &esc(s(g, "stability")?),
                    &esc(s(g, "candidates")?),
                ],
            ));
        }
    }
    if geo_html.is_empty() {
        geo_html = fill(asset!("geo-empty"), &[&esc(freshness)])
    }
    let selected = endpoints.iter().map(|e| e.id).collect::<Vec<_>>();
    let cb = endpoint_checkboxes(&endpoints, &selected, &[], &products, now);
    let mut nonces = nonces.iter().copied();
    let mut users_html = String::new();
    for u in users {
        users_html.push_str(&user_row(u, &products, &map, base, now, &mut nonces)?)
    }
    if nonces.next().is_some() {
        return None;
    }
    if users_html.is_empty() {
        users_html = asset!("users-empty").into()
    }
    let (total, enabled, healthy, checked, active, total_users) = (
        total.to_string(),
        enabled.to_string(),
        healthy.to_string(),
        checked.to_string(),
        active.to_string(),
        total_users.to_string(),
    );
    let route = route_map(&endpoints, &map, &products, now);
    let grid = health_grid(&endpoints, &map, &raw_map, now)?;
    let content = fill(
        asset!("frame"),
        &[
            tone,
            &esc(&state),
            &route,
            &signal,
            &signal,
            &caption,
            &active,
            &total_users,
            &enabled,
            &total,
            &enabled,
            &total,
            &healthy,
            &healthy,
            &checked,
            &total,
            &devices_html,
            class,
            value,
            &domains.to_string(),
            &cache_check,
            if running { "disabled" } else { "" },
            if running { "" } else { "disabled" },
            &latest,
            &esc(freshness),
            &geo_html,
            &grid,
            &total_users,
            &cb,
            &users_html,
            QR,
        ],
    );
    Some(page("VPN Admin", &admin_dashboard_layout(&content)))
}

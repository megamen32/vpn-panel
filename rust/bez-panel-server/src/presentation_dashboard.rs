use crate::{
    presentation_admin::admin_layout,
    presentation_shell::{html_text as escape, page},
    subscription_hysteria2::encoded,
};
use serde_json::Value;
#[path = "presentation_detail.rs"]
mod user_detail;
pub use user_detail::detail;
pub struct User {
    pub data: Value,
    pub grants: Option<(String, String)>,
    pub activity: UserActivity,
}
#[derive(Clone, Default)]
pub struct UserActivity {
    pub last_check_in: Option<String>,
    pub speed_test: Option<(f64, String)>,
}
fn text(v: &Value, k: &str) -> String {
    escape(v[k].as_str().unwrap_or_default())
}
fn count(v: &Value, k: &str) -> u64 {
    v[k].as_u64().unwrap_or_default()
}
fn items(v: &Value) -> &[Value] {
    v.as_array().map_or(&[], Vec::as_slice)
}
fn active(v: &Value) -> bool {
    v["enabled"] == true && v["client_enabled"] == true
}
const MAX_HEALTH_AGE: i64 = 4500;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RouteVerdict {
    Ready,
    HomeUnreachable,
    Broken,
    Unknown,
}

/// `None` means no comparable measurement, not a failed connection.
/// Foreign success does not make an endpoint ready for home users.
pub fn route_verdict(home: Option<bool>, foreign: Option<bool>) -> RouteVerdict {
    match (home, foreign) {
        (Some(true), _) => RouteVerdict::Ready,
        (Some(false), Some(true)) => RouteVerdict::HomeUnreachable,
        (Some(false), Some(false)) => RouteVerdict::Broken,
        _ => RouteVerdict::Unknown,
    }
}

fn fresh(stamp: Option<i64>, now: i64) -> bool {
    stamp.is_some_and(|t| (0..=MAX_HEALTH_AGE).contains(&now.saturating_sub(t)))
}

fn state(v: &Value, now: i64) -> (&'static str, &'static str) {
    if v["enabled"] != true {
        return ("disabled", "Disabled");
    }
    let stamp = v["stamp"].as_i64();
    let pass = count(v, "pass_count");
    let total = pass + count(v, "fail_count");
    let home = (fresh(stamp, now) && total >= 3).then(|| {
        v["last_ok"].as_bool().unwrap_or_else(|| {
            // Older producers only send the aggregate.
            pass >= 2 && pass * 10 >= total * 7
        })
    });
    let foreign = &v["foreign"];
    let remote_stamp = foreign["foreign_stamp"].as_i64();
    // The five-minute home run replaces `stamp` long before the next foreign
    // run, so pair by closeness in time, in either direction.
    let foreign_ok = (fresh(remote_stamp, now)
        && remote_stamp
            .zip(stamp)
            .is_some_and(|(remote, home)| remote.saturating_sub(home).saturating_abs() <= 1800))
    .then(|| foreign["ok"].as_bool())
    .flatten();
    match route_verdict(home, foreign_ok) {
        RouteVerdict::Ready => ("ready", "работает"),
        RouteVerdict::HomeUnreachable => ("home-unreachable", "не открывается из дома"),
        RouteVerdict::Broken => ("fail", "сломан"),
        RouteVerdict::Unknown if fresh(stamp, now) && total < 3 => ("insufficient", "нет данных"),
        RouteVerdict::Unknown => ("unknown", "нет данных"),
    }
}
fn buttons(base: &str, user: &User) -> String {
    let Some((mac, win)) = &user.grants else {
        return String::new();
    };
    let token = user.data["token"].as_str().unwrap_or_default();
    let key = encoded(token, false);
    let links=[("Sub",format!("{base}/sub/{key}/plain")),("V2Box",format!("{base}/sub/{key}/happ-json")),("Mac",format!("curl -fsSL '{base}/install/macos.sh?token={key}' | zsh")),("macOS",format!("(set -o pipefail && curl -q -fsSL --proto '=https' -H 'Authorization: Bearer {mac}' '{base}/install/bez' | /bin/bash -s -- bootstrap-install)")),("Windows",format!("iwr -useb -Headers @{{Authorization='Bearer {win}'}} '{base}/install/bez-windows' | iex")),("QR",token.to_owned())];
    links.iter().map(|(label,value)|{let action=if *label=="QR"{"openQr"}else{"copyText"};format!(r#"<button class="btn btn-ghost btn-sm" data-copy="{}" onclick="{action}(this.dataset.copy)">{label}</button>"#,escape(value))}).collect::<Vec<_>>().concat()
}
fn activity_summary(activity: &UserActivity) -> String {
    let check_in = activity
        .last_check_in
        .as_deref()
        .map(|seen| format!("Last Bez check-in: {}", escape(seen)));
    let speed = activity.speed_test.as_ref().map(|(speed, measured_at)| {
        let mbps = if *speed < 0.1 {
            "&lt;0.1".into()
        } else {
            format!("{speed:.1}")
        };
        format!(
            "Best speed in last measured test: {mbps} Mbps ({})",
            escape(measured_at)
        )
    });
    let metrics: Vec<_> = [check_in, speed].into_iter().flatten().collect();
    if metrics.is_empty() {
        "No recorded client activity".into()
    } else {
        metrics.join(" · ")
    }
}
fn row(base: &str, user: &User) -> String {
    let u = &user.data;
    let id = text(u, "account_id");
    let name = text(u, "display_name");
    let login = text(u, "login");
    let initials = escape(
        &u["display_name"]
            .as_str()
            .unwrap_or_default()
            .split_whitespace()
            .filter_map(|s| s.chars().next())
            .take(2)
            .collect::<String>()
            .to_uppercase(),
    );
    let status = if active(u) { "Active" } else { "Paused" };
    let dns = if u["smart_dns_enabled"] == true && !u["smart_dns_client_id"].is_null() {
        "on"
    } else {
        "off"
    };
    let happ = if u["happ_status"].is_null() {
        String::new()
    } else {
        format!(
            "Happ {} · {} devices",
            if u["happ_status"] == 10 { "on" } else { "off" },
            count(u, "device_count")
        )
    };
    let summary = activity_summary(&user.activity);
    let controls = buttons(base, user);
    format!(
        r#"<div class="user-row"><div class="user-info"><div class="user-avatar">{initials}</div><div><div class="user-name">{name}</div><div class="user-login">@{login}</div></div></div><div class="user-meta"><span class="user-status">{status} · DNS {dns} {happ}</span><span class="user-summary">{summary}</span></div><div class="user-actions"><a class="btn btn-secondary btn-sm" href="/admin/users/{id}">Edit</a>{controls}</div></div>"#
    )
}
fn route(e: &Value, now: i64) -> String {
    let (s, status) = state(e, now);
    let css = match s {
        "ready" | "fail" => s,
        _ => "unknown",
    };
    let id = text(e, "id");
    let label = text(e, "label");
    let kind = text(e, "kind");
    let pass = count(e, "pass_count");
    let total = pass + count(e, "fail_count");
    let ratio = (pass * 100 + total / 2)
        .checked_div(total)
        .unwrap_or_default();
    format!(
        r#"<article class="route-node {css}" data-route-id="{id}" data-route-state="{s}"><div class="route-node-head"><span class="route-dot"></span><strong>{label}</strong></div><div class="route-kind">{kind} · {status}</div><div class="route-meter" role="img" aria-label="{pass} of {total} checks passed"><span style="width:{ratio}%"></span></div><div class="route-foot"><span>{pass}/{total} checks</span><strong>{ratio}%</strong></div></article>"#
    )
}
fn choice(e: &Value) -> String {
    let enabled = if e["enabled"] == true { "ON" } else { "OFF" };
    format!(
        r#"<label class="endpoint-check"><input type="checkbox" name="endpointIds" value="{}" checked> {} · {} · {enabled}</label>"#,
        text(e, "id"),
        text(e, "label"),
        text(e, "kind")
    )
}
fn group(g: &Value) -> String {
    let hints = ["selected", "latency", "stability", "candidates"]
        .map(|k| format!(r#"<div class="stat-hint">{}</div>"#, text(g, k)))
        .concat();
    format!(
        r#"<article class="stat-card" data-geo-group="{}"><div class="stat-label">{}</div><div class="stat-value" style="font-size:15px">{}</div>{hints}</article>"#,
        text(g, "id"),
        text(g, "label"),
        text(g, "state")
    )
}
pub fn render(
    base: &str,
    records: &[User],
    endpoints: &[Value],
    geo_status: &Value,
    router_status: &Value,
    now: i64,
) -> String {
    let enabled_routes = || endpoints.iter().filter(|e| e["enabled"] == true);
    let enabled = enabled_routes().count();
    let checked = enabled_routes().filter(|e| !e["stamp"].is_null()).count();
    let healthy = enabled_routes()
        .filter(|e| state(e, now).0 == "ready")
        .count();
    let percent = (healthy * 100 + enabled / 2)
        .checked_div(enabled)
        .unwrap_or_default();
    let (tone, signal) = if enabled == 0 {
        ("muted", "No enabled routes".into())
    } else if checked == 0 {
        ("muted", "No checks yet".into())
    } else if healthy == enabled {
        ("", "All lanes clear".into())
    } else {
        ("warn", format!("{healthy} of {enabled} ready"))
    };
    let caption = format!("{healthy} ready of {enabled} enabled routes");
    let last = enabled_routes()
        .max_by_key(|e| count(e, "stamp"))
        .and_then(|e| e["checked"].as_str())
        .map(escape)
        .unwrap_or_else(|| "Never".into());
    let routes = format!(
        r#"<div class="route-map">{}</div>"#,
        endpoints
            .iter()
            .map(|e| route(e, now))
            .collect::<Vec<_>>()
            .concat()
    );
    let choices = endpoints.iter().map(choice).collect::<Vec<_>>().concat();
    let linked = records
        .iter()
        .filter(|u| !u.data["happ_status"].is_null())
        .count();
    let devices = records
        .iter()
        .map(|u| count(&u.data, "device_count"))
        .sum::<u64>();
    let users = records
        .iter()
        .map(|u| row(base, u))
        .collect::<Vec<_>>()
        .concat();
    let (router, tint, start, stop) = match router_status["serviceRunning"].as_bool() {
        Some(true) => ("on", "green", "disabled", ""),
        Some(false) => ("off", "red", "", "disabled"),
        None => ("unknown", "", "", ""),
    };
    let scope = format!(
        "{} domains in scope · {}",
        items(&router_status["scopeConfig"]["domains"]).len(),
        text(router_status, "checkedAt")
    );
    let geo = items(&geo_status["groups"])
        .iter()
        .map(group)
        .collect::<Vec<_>>()
        .concat();
    let body = format!(
        include_str!("presentation_assets/dashboard.html"),
        usersCount = records.len(),
        active = records.iter().filter(|u| active(&u.data)).count(),
        blue = if devices > 0 { "blue" } else { "" },
        routerTone = tint,
        freshness = text(geo_status, "freshness"),
        grid = &routes,
        qr = include_str!("presentation_assets/account-qr-modal.html"),
        script = include_str!("presentation_assets/dashboard.js"),
        tone = tone,
        signal = signal,
        routes = routes,
        percent = percent,
        caption = caption,
        enabled = enabled,
        healthy = healthy,
        devices = devices,
        linked = linked,
        router = router,
        scope = scope,
        start = start,
        stop = stop,
        last = last,
        geo = geo,
        choices = choices,
        users = users
    );
    page(
        "VPN Admin",
        &admin_layout("/admin", &body).replacen(
            "class=\"main-content \"",
            "class=\"main-content admin-dashboard\"",
            1,
        ),
    )
}

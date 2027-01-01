use super::*;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};

fn copy(label: &str, value: &str) -> String {
    format!(
        r#"<button type="button" class="btn btn-secondary btn-sm" data-copy="{}" onclick="copyText(this.dataset.copy)">{label}</button>"#,
        escape(value)
    )
}
fn action(path: &str, label: &str) -> String {
    format!(
        r#"<button type="button" class="btn btn-secondary btn-sm" data-action="{path}">{label}</button>"#
    )
}
fn toggle(api: &str, name: &str, on: bool) -> String {
    format!(
        r#"<form method="post" action="{api}/{name}/toggle"><input type="hidden" name="enabled" value="{}"><button class="btn btn-secondary">{} {name}</button></form>"#,
        !on,
        if on { "Disable" } else { "Enable" }
    )
}
fn dns(u: &Value, api: &str, base: &str, host: &str) -> String {
    let links = u["smart_dns_client_id"]
        .as_str()
        .map(|id| {
            let profile = format!(
                "{base}/sub/{}/smart-dns.mobileconfig",
                encoded(u["token"].as_str().unwrap_or_default(), false)
            );
            let doh = format!("https://{host}/dns-query/{id}");
            format!(
                "<p>{}</p>{}{}{}{}{}",
                escape(id),
                copy("Copy client ID", id),
                copy("DoH", &doh),
                copy("DoT", &format!("{id}.{host}")),
                if u["token"].is_string() {
                    format!(
                        r#"<a class="btn" href="{}">Apple profile</a>{}"#,
                        escape(&profile),
                        copy("Copy link", &profile)
                    )
                } else {
                    String::new()
                },
                toggle(api, "smart-dns", u["smart_dns_enabled"] == true)
            )
        })
        .unwrap_or_default();
    let label = if links.is_empty() {
        "Generate Smart DNS ID"
    } else {
        "Rotate Smart DNS ID"
    };
    format!(
        r#"<section class="card"><h3>Smart DNS</h3>{links}<form method="post" action="{api}/smart-dns/generate" onsubmit="return confirm('Issue a new Smart DNS ID? Existing DNS profiles will stop working.')"><button class="btn btn-secondary">{label}</button></form>{}</section>"#,
        toggle(api, "routing", u["routing_enabled"] == true)
    )
}
fn settings(v: &Value) -> String {
    const OPTIONS: [(&str, &str, &str); 15] = [
        (
            "subscription-auto-update-enable",
            "Auto-update subscriptions",
            "false true",
        ),
        (
            "subscription-autoconnect",
            "Auto-connect on subscription load",
            "false true",
        ),
        (
            "subscription-autoconnect-type",
            "Auto-connect type",
            "lastused lowestdelay",
        ),
        (
            "subscription-ping-onopen-enabled",
            "Ping on open",
            "false true",
        ),
        (
            "subscription-always-hwid-enable",
            "Always send HWID",
            "false true",
        ),
        (
            "subscription-auto-update-open-enable",
            "Auto-update on open",
            "false true",
        ),
        ("local-dns-enable", "Local DNS", "false true"),
        ("fragmentation-enable", "Fragmentation", "false true"),
        ("fragmentation-type", "Fragmentation type", "xray advanced"),
        (
            "fragmentation-packets",
            "Fragmentation packets",
            "tlshello 1-3",
        ),
        ("ping-type", "Ping type", "proxy tcp icmp"),
        ("app-auto-start", "App auto-start", "false true"),
        (
            "notification-subs-expire",
            "Subscription expiry notification",
            "false true",
        ),
        (
            "server-address-resolve-enable",
            "Server address resolve",
            "false true",
        ),
        ("per-app-proxy-mode", "Per-app proxy mode", "off on bypass"),
    ];
    OPTIONS.iter().map(|&(key,label,values)|{
        let options=values.split_whitespace().map(|s|format!("<option{}>{s}</option>",if v[key]==s||v[key].as_bool().is_some_and(|b|b.to_string()==s){" selected"}else{""})).collect::<Vec<_>>().concat();
        format!(r#"<label class="happ-setting-row">{label}<select name="happ_{key}">{options}</select></label>"#)
    }).collect::<Vec<_>>().concat()
}
fn happ(data: &Value, api: &str, provider: &str) -> String {
    let install = &data["install"];
    let Some(code) = install["install_code"].as_str() else {
        return action("/happ/create-install", "Create Happ install");
    };
    let devices = items(&data["hwids"]);
    let rows = devices
        .iter()
        .map(|d| {
            let fields = [
                "device_name",
                "device_model",
                "os_version",
                "app_version",
                "hwid",
                "last_seen_at",
            ]
            .map(|key| text(d, key))
            .join(" · ");
            format!(
                "<li>{fields} {}</li>",
                action(
                    &format!("/happ/hwid/{}/delete", count(d, "id")),
                    "Delete HWID"
                )
            )
        })
        .collect::<Vec<_>>()
        .concat();
    let limit = count(install, "install_limit");
    format!(
        r#"<p>{} · {} / {limit} devices · {}</p>{}{}{}{}{}<ul>{rows}</ul><form method="post" action="{api}/happ/settings">{}<button class="btn btn-primary">Save Happ settings</button></form>{}{}"#,
        escape(code),
        devices.len(),
        if install["status"] == 10 {
            "Active"
        } else {
            "Paused"
        },
        copy("Copy code", code),
        copy(
            "Install deeplink",
            &format!("happ://install/{provider}/{code}")
        ),
        action("/happ/update-limit", "Change limit"),
        action("/happ/toggle-status", "Toggle status"),
        action("/happ/sync-hwids", "Sync HWIDs"),
        settings(&install["happ_settings"]),
        action("/happ/push-settings", "Push settings"),
        action("/happ/push-subscription", "Update subscription")
    )
}
fn support(row: &Value, api: &str) -> String {
    let state = &row["device_state"];
    let mac = state["platform"] == "macos";
    let device = row["device_id"].as_str().unwrap_or_default();
    let form = if row["available"] == true
        && (mac || state["platform"] == "windows")
        && device.len() == 64
        && device.bytes().all(|b| b.is_ascii_hexdigit())
    {
        let actions = [
            "check",
            "repair",
            "update",
            "connection-http",
            "profile-smart",
            "profile-full",
            "connection-socks",
            "connection-smart-dns",
            "connection-vpn",
            "auto-speed",
            "auto-ping",
            "auto-balanced",
        ];
        let choices = actions
            .iter()
            .take(if mac { 12 } else { 6 })
            .map(|s| format!("<option>{s}</option>"))
            .collect::<Vec<_>>()
            .concat();
        format!(
            r#"Allowed until {}<form method="post" action="{api}/bez-support/{device}"><select name="action">{choices}</select><button class="btn btn-primary">Send action</button></form>"#,
            text(row, "consent_until")
        )
    } else {
        "Remote support unavailable".into()
    };
    format!(
        "<p>{} · {} · {} · {}</p>{form}",
        text(row, "installation"),
        text(state, "platform"),
        text(state, "version"),
        text(row, "last_action")
    )
}
fn diagnostics(v: &Value, api: &str) -> String {
    let devices = items(&v["devices"])
        .iter()
        .map(|d| {
            let state = &d["state"];
            let description = ["platform", "arch", "version", "profile", "connection"]
                .map(|key| text(state, key))
                .join(" · ");
            let routes = items(&state["activeRoutes"])
                .iter()
                .map(|r| format!("<li>{}: {}</li>", text(r, "group"), text(r, "endpoint")))
                .collect::<Vec<_>>()
                .concat();
            format!(
                "<p>{} · {description} · {} · {} · {}</p><ul>{routes}</ul>",
                text(d, "installation"),
                if d["online"] == true {
                    "Recent heartbeat"
                } else {
                    "No recent data"
                },
                text(d, "last_seen"),
                text(&state["lastError"], "code")
            )
        })
        .collect::<Vec<_>>()
        .concat();
    let reports=items(&v["reports"]).iter().map(|r|{
        let samples=items(&r["samples"]).iter().take(128).map(|s|format!("<tr><td>{} / {}</td><td>{}</td><td>{}</td><td>{}</td></tr>",text(s,"group"),text(s,"endpoint"),escape(&s["latencyMs"].to_string()),escape(&s["speedMbps"].to_string()),s["reachable"]==true)).collect::<Vec<_>>().concat();
        format!("<details><summary>{} · {} · {}</summary><table><tr><th>Route</th><th>ms</th><th>Mbps</th><th>Reachable</th></tr>{samples}</table></details>",text(r,"installation"),text(r,"checked_at"),text(r,"strategy"))
    }).collect::<Vec<_>>().concat();
    let sessions = items(&v["support"])
        .iter()
        .map(|d| support(d, api))
        .collect::<Vec<_>>()
        .concat();
    format!(
        r#"<section class="card"><h3>BezVPN diagnostics and support</h3>{devices}{reports}<h4>Remote support</h4><p>Requires local consent from the device owner.</p>{sessions}</section>"#
    )
}
fn traffic(v: &Value) -> String {
    let message = match v["state"].as_str() {
        Some("error") => "Traffic collection unavailable.",
        Some("off") | None if v.is_null() || v["state"] == "off" => {
            "Traffic collection is not enabled."
        }
        _ => "",
    };
    let unavailable = v["unavailable"].as_u64().unwrap_or_default();
    let sampled = v["sampled"].as_u64().unwrap_or_default();
    let coverage = if unavailable > 0 {
        format!("<p>{unavailable} configured Xray source(s) have no current response. Totals may be incomplete.</p>")
    } else {
        String::new()
    };
    let mixed = if v["mixed"] == true {
        "<p>A shared relay key is excluded at the exit to prevent double counting. Direct traffic using that key is not included.</p>"
    } else {
        ""
    };
    let gap = if v["gap"] == true {
        "<p>A counter restart or reset may have left unmeasured traffic in this period.</p>"
    } else {
        ""
    };
    let period = |title: &str, history: &str, up: &str, down: &str| {
        if (sampled == 0 || unavailable > 0 || v["mixed"] == true) && v[history] != true {
            format!("<p>{title}: no measured volume available.</p>")
        } else {
            format!(
                "<p>{title}: sent {} B · received {} B</p>",
                text(v, up),
                text(v, down)
            )
        }
    };
    let totals = [
        period("Today", "todayHistory", "todayUp", "todayDown"),
        period("Last 30 calendar days", "history", "monthUp", "monthDown"),
    ]
    .concat();
    let updated = if sampled > 0 {
        format!(
            "<p>First sample: {} · latest update: {} (Moscow time)</p>",
            text(v, "initial"),
            text(v, "updated")
        )
    } else {
        String::new()
    };
    let content = if message.is_empty() {
        format!("{coverage}{mixed}{gap}{totals}{updated}")
    } else {
        format!("<p>{message}</p>")
    };
    format!(r#"<section class="card"><h3>Xray traffic</h3>{content}</section>"#)
}

pub fn detail(
    base: &str,
    user: &User,
    endpoints: &[Value],
    data: &Value,
    provider: &str,
    invites: bool,
) -> String {
    let u = &user.data;
    let id = text(u, "account_id");
    let api = format!("/api/admin/users/{id}");
    let name = text(u, "display_name");
    let login = text(u, "login");
    let choices=endpoints.iter().map(|e|{
        let checked=if items(&u["profiles"]).contains(&e["id"]){"checked"}else{""};
        format!(r#"<label class="endpoint-check"><input type="checkbox" name="endpointIds" value="{}" {checked}> {} · {} · {} · {} ms</label>"#,text(e,"id"),text(e,"label"),if e["enabled"]==true{"ON"}else{"OFF"},text(e,"checked"),escape(&e["latency_ms"].to_string()))
    }).collect::<Vec<_>>().concat();
    let imports = u["token"]
        .as_str()
        .map(|token| {
            let managed = format!("{base}/sub/{}/happ-json", encoded(token, false));
            format!(
                "{}{}",
                copy(
                    "Happ deeplink",
                    &format!(
                        "happ://subscription-url/add/{}",
                        URL_SAFE_NO_PAD.encode(&managed)
                    )
                ),
                copy(
                    "V2Box deeplink",
                    &format!(
                        "v2box://install-sub?url={}&name=BezVPN",
                        encoded(&managed, false)
                    )
                )
            )
        })
        .unwrap_or_default();
    let body = format!(
        r#"<div id="user-detail" data-api="{api}"><a href="/admin">← Users</a><h2>{name} · @{login}</h2>
    <section class="card"><h3>Account settings</h3><form id="user-settings-form" method="post" action="{api}/update">
    <label>Name<input class="input" name="displayName" required value="{name}"></label><label>Login<input class="input" name="login" required value="{login}"></label>
    <label>New password<input class="input" name="password" type="password" autocomplete="new-password" placeholder="Leave empty to keep current"></label>
    <label><input type="checkbox" name="enabled" value="true" {}> Enabled</label><h4>Endpoints</h4>{choices}<button class="btn btn-primary">Save changes</button><span id="edit-state"></span></form>
    <p>Endpoint scope: {}</p>{}{}{}</section>
    <section class="card"><h3>Subscription and setup</h3>{}{imports}{}<div id="individual-links"></div></section>
    {}<section class="card"><h3>Happ</h3>{}</section>{}{}
    <section class="card">{}{}</section></div>{}<script>{}</script>"#,
        if u["enabled"] == true { "checked" } else { "" },
        text(u, "endpoint_scope"),
        action("/endpoint-scope?all", "All endpoints"),
        action("/endpoint-scope?working", "Working endpoints"),
        text(u, "xray_uuid"),
        buttons(base, user),
        if invites && user.grants.is_some() {
            crate::invitation::section(&id, true)
        } else {
            String::new()
        },
        dns(u, &api, base, data["dnsHost"].as_str().unwrap_or_default()),
        happ(data, &api, provider),
        diagnostics(data, &api),
        traffic(&data["traffic"]),
        action("/rotate-token", "Rotate subscription"),
        action("", "Delete account"),
        include_str!("presentation_assets/account-qr-modal.html"),
        include_str!("presentation_assets/user-detail.js")
    );
    crate::presentation::admin_page("VPN user", "/admin", &body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn traffic_card_reports_unavailable_without_inventing_zero() {
        let v = json!({"sampled":1, "unavailable":1, "history":true, "todayHistory":false,
            "todayUp":"0", "todayDown":"0", "monthUp":"18", "monthDown":"20",
            "initial":"2026-12-30 20:00:00", "updated":"2026-12-31 16:00:00"});
        let html = traffic(&v);
        assert!(html.contains("no current response"));
        assert!(html.contains("Today: no measured volume available"));
        assert!(html.contains("sent 18 B · received 20 B"));
        assert!(html.contains("2026-12-31 16:00:00"));
        assert!(traffic(&json!({"sampled":1, "mixed":true}))
            .contains("Direct traffic using that key is not included"));
    }
}

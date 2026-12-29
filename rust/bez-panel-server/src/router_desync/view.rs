use super::*;
use bez_panel_server::{
    presentation::{admin_page, html_text as escape},
    presentation_router_desync::router_desync_unavailable,
};
fn age(seconds: Option<u64>) -> String {
    match seconds {
        None => "unknown".into(),
        Some(s @ 0..=89) => format!("{s}s ago"),
        Some(s @ 90..=5399) => format!("{} min ago", (s + 30) / 60),
        Some(s @ 5400..=172799) => format!("{} h ago", (s + 1800) / 3600),
        Some(s) => format!("{} d ago", (s + 43200) / 86400),
    }
}
fn addresses(v: &Value) -> String {
    let list = strings(v);
    if list.is_empty() {
        return r#"<span class="muted">none</span>"#.into();
    }
    let shown = list
        .iter()
        .take(24)
        .map(|a| format!("<code>{}</code>", escape(a)))
        .collect::<Vec<_>>()
        .join(", ");
    if list.len() > 24 {
        format!(
            r#"{shown} <span class="muted">+{} more</span>"#,
            list.len() - 24
        )
    } else {
        shown
    }
}
fn row(v: &Value, edge: bool) -> String {
    let tags = strings(&v["sources"])
        .iter()
        .map(|s| format!(r#"<span class="tag tag-info">{}</span>"#, escape(s)))
        .collect::<Vec<_>>()
        .join(" ");
    let id = if edge { "fleet edges" } else { text(&v["id"]) };
    let domains = if edge {
        "—".into()
    } else {
        format!("{} domains", items(&v["domains"]).count())
    };
    format!(
        r#"<tr>
      <td>{}<div class="muted" style="font-size:12px">{}</div></td>
      <td>{tags}</td>
      <td style="font-size:12px">{domains}</td>
      <td style="font-size:12px">{} addresses<div>{}</div></td>
    </tr>"#,
        escape(text(&v["label"])),
        escape(id),
        items(&v["addresses"]).count(),
        addresses(&v["addresses"])
    )
}
fn file_row(v: &Value) -> String {
    let role = match text(&v["role"]) {
        "panel" => "written by the panel",
        "resolver" => "written by the router resolver",
        _ => "unknown owner",
    };
    format!(
        r#"<tr>
      <td><code>{}</code><div class="muted" style="font-size:12px">{role}</div></td>
      <td style="font-size:12px">{} entries</td>
      <td style="font-size:12px">{}<div class="muted">{}</div></td>
    </tr>"#,
        escape(text(&v["file"])),
        v["count"].as_u64().unwrap_or_default(),
        escape(v["updatedAt"].as_str().unwrap_or("unknown")),
        age(v["ageSeconds"].as_u64())
    )
}
pub(super) fn render(s: &Value, msg: &str) -> String {
    if s["reachable"] != true {
        return router_desync_unavailable(s["error"].as_str());
    }
    let running = s["serviceRunning"] == true;
    let p = &s["plan"];
    let plan = match text(&p["mode"]) {
        "hook" => format!(
            "kernel set filled by <code>{}</code>",
            escape(text(&p["hookFile"]))
        ),
        "userspace-ipset" => format!(
            "nfqws address list <code>{}</code>",
            escape(text(&p["listFile"]))
        ),
        "userspace-hostlist" => format!(
            "nfqws domain list <code>{}</code>",
            escape(text(&p["listFile"]))
        ),
        _ => "unknown".into(),
    };
    let j = &s["job"];
    let job = if j.is_null() {
        String::new()
    } else {
        let (tag, state, details) = if j["running"] == true {
            (
                "tag-warning",
                "running",
                format!("started {}", escape(text(&j["startedAt"]))),
            )
        } else if j["ok"] == true {
            ("tag-success", "finished", escape(text(&j["message"])))
        } else {
            ("tag-warning", "failed", escape(text(&j["message"])))
        };
        format!(
            r#"<tr><td>refresh job</td><td><span class="tag {tag}">{state}</span> {details}</td></tr>"#
        )
    };
    let tg = &s["telegramIpsetMembers"];
    let telegram = if items(tg).count() == 0 {
        String::new()
    } else {
        format!(
            r#"<tr>
        <td>Telegram DC ranges<div class="muted" style="font-size:12px">router ipset telegram_v4</div></td>
        <td><span class="tag tag-info">router ipset telegram_v4</span></td>
        <td style="font-size:12px">—</td>
        <td style="font-size:12px">{} ranges<div>{}</div></td>
      </tr>"#,
            items(tg).count(),
            addresses(tg)
        )
    };
    let files = &s["files"];
    let oldest = items(files).filter_map(|v| v["ageSeconds"].as_u64()).max();
    let scope = &s["scope"];
    let cfg = &s["scopeConfig"];
    let domains = strings(&cfg["domains"]);
    let change = &s["change"];
    let body = format!(
        include_str!("page.html"),
        notice = if msg.is_empty() {
            String::new()
        } else {
            format!(
                r#"<div class="card" style="border-color:var(--success);color:var(--success)">{}</div>"#,
                escape(msg)
            )
        },
        tag = if running {
            "tag-success"
        } else {
            "tag-warning"
        },
        state = if running {
            "desync running"
        } else {
            "desync stopped"
        },
        service = escape(text(&s["serviceState"])),
        pid = escape(s["nfqwsPid"].as_str().unwrap_or("—")),
        rule = escape(s["nftDestinationRule"].as_str().unwrap_or("not found")),
        set = escape(
            s["set"]["name"]
                .as_str()
                .or(p["setName"].as_str())
                .unwrap_or("—")
        ),
        count = s["set"]["count"].as_u64().unwrap_or_default(),
        plan = plan,
        list = escape(s["runningListFile"].as_str().unwrap_or("—")),
        change = if change.is_null() {
            "no comparison yet".into()
        } else {
            format!(
                "{} added, {} removed since the last refresh",
                change["added"].as_u64().unwrap_or_default(),
                change["removed"].as_u64().unwrap_or_default()
            )
        },
        stale = if oldest.unwrap_or_default() > 43200 {
            "tag-warning"
        } else {
            "tag-success"
        },
        age = age(oldest),
        checked = escape(text(&s["checkedAt"])),
        job = job,
        start = if running { "disabled" } else { "" },
        stop = if running { "" } else { "disabled" },
        domains = domains.len(),
        scope = escape(&domains.join("\n")),
        source = if cfg.is_null() {
            "no scope recorded yet".into()
        } else {
            escape(&format!(
                "source: {}, updated {}",
                text(&cfg["source"]),
                text(&cfg["updatedAt"])
            ))
        },
        files = items(files).count(),
        file_rows = if items(files).count() == 0 {
            r#"<tr><td colspan="3" class="muted">No list file found in the router config.</td></tr>"#.into()
        } else {
            items(files).map(file_row).collect::<Vec<_>>().join("\n")
        },
        services = items(&scope["services"]).count(),
        edge = if scope.is_null() {
            String::new()
        } else {
            row(&scope["edge"], true)
        },
        rows = items(&scope["services"])
            .map(|v| row(v, false))
            .collect::<Vec<_>>()
            .join("\n"),
        telegram = telegram,
        empty = if scope.is_null() {
            r#"<tr><td colspan="4" class="muted">No scope recorded yet — run a refresh.</td></tr>"#
        } else {
            ""
        }
    );
    admin_page("Router DPI desync", PAGE, &body)
}

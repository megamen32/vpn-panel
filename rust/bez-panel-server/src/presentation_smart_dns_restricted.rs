use super::smart_dns_sections::fill;
use crate::presentation_shell::html_text;
use serde_json::Value;
use std::collections::BTreeMap;

const SECTION: &str = include_str!("presentation_assets/smart-dns-restricted-section.html");
const ROW: &str = include_str!("presentation_assets/smart-dns-restricted-row.html");
const STALE_AFTER_MS: i64 = 90 * 60 * 1000;
const FUTURE_TOLERANCE_MS: i64 = 5 * 60 * 1000;

/// Products/observations are prepared by the existing authenticated page caller.
/// A missing parsed timestamp is invalid when an observation exists, not fresh.
/// A source's optional `href` is the canonical HTTP(S) display URL already
/// normalized by the caller; the renderer never resolves/fetches it.
#[derive(Default)]
pub struct SmartDnsRestricted<'a> {
    pub view: Option<&'a Value>,
    pub status_error: Option<&'a str>,
    pub now_ms: i64,
    pub generated_ms: Option<i64>,
}

struct Lane<'a> {
    id: &'a str,
    label: String,
    description: String,
}

fn list(value: &Value) -> &[Value] {
    value.as_array().map(Vec::as_slice).unwrap_or_default()
}

fn text<'a>(value: &'a Value, fallback: &'a str) -> &'a str {
    value.as_str().unwrap_or(fallback)
}

fn shown(value: &Value) -> String {
    match value {
        Value::String(value) => html_text(value),
        Value::Number(_) | Value::Bool(_) => html_text(&value.to_string()),
        _ => String::new(),
    }
}

fn joined(list: &Value, sep: &str) -> String {
    self::list(list)
        .iter()
        .filter_map(Value::as_str)
        .collect::<Vec<_>>()
        .join(sep)
}

fn by_id(items: &Value) -> BTreeMap<&str, &Value> {
    list(items)
        .iter()
        .filter_map(|row| row["id"].as_str().map(|id| (id, row)))
        .collect()
}

fn natural(value: &Value) -> u64 {
    value.as_u64().unwrap_or_default()
}

fn probe_cell(result: Option<&Value>) -> String {
    let Some(result) = result else {
        return "<span class=\"tag tag-neutral\" title=\"No result for this lane\">no measurement</span>".into();
    };
    let attempts = natural(&result["attempts"]);
    let successes = natural(&result["successes"]);
    let error = html_text(text(&result["error"], "no diagnostic message"));
    if attempts == 0 {
        return format!("<span class=\"tag tag-neutral\" title=\"{error}\">skipped</span>");
    }
    let stability = text(&result["stability"], "undefined");
    if stability == "flaky" || stability == "down" {
        let (tag, label) = if stability == "flaky" {
            ("tag-warning", "flaky")
        } else {
            ("tag-error", "unreachable")
        };
        return format!("<span class=\"tag {tag}\" title=\"{error}\">{label} · {successes}/{attempts} attempts</span>");
    }
    if stability != "stable" || result["reachable"] != true {
        return format!("<span class=\"tag tag-neutral\" title=\"Unknown or contradictory state: {}\">no measurement</span>", html_text(stability));
    }
    let code = result["httpCode"].as_i64().map_or_else(
        || "TLS/HTTP available".into(),
        |code| format!("HTTP {code}"),
    );
    let latency = result["latencyMs"]
        .as_f64()
        .map_or_else(String::new, |ms| format!(" · {ms} ms"));
    let remote = text(&result["remoteIp"], "");
    let title = if remote.is_empty() {
        "Available".into()
    } else {
        html_text(&format!("Available · remote {remote}"))
    };
    format!("<span class=\"tag tag-success\" title=\"{title}\">stable · {code}{latency}</span>")
}

fn status_meta(status: &Value, catalog: &Value, input: &SmartDnsRestricted<'_>) -> String {
    if let Some(error) = input.status_error.filter(|error| !error.is_empty()) {
        return format!(
            "<span class=\"tag tag-warning\">status file error</span><br><span>{}</span>",
            html_text(error)
        );
    }
    if status.is_null() {
        return "<span class=\"tag tag-neutral\" title=\"Waiting for the first scheduled probe.\">no measurement</span><br><span>The first probe has not run yet.</span>".into();
    }
    let age = input
        .generated_ms
        .map(|value| input.now_ms.saturating_sub(value));
    let invalid = age.is_none() || age.is_some_and(|age| age < -FUTURE_TOLERANCE_MS);
    let catalog_changed = status["catalogUpdatedAt"] != catalog["updatedAt"];
    let stale = invalid || age.is_some_and(|age| age > STALE_AFTER_MS) || catalog_changed;
    let (tag, label) = if stale {
        ("tag-warning", "stale")
    } else {
        ("tag-success", "up to date")
    };
    let reason = if invalid {
        " · invalid time"
    } else if catalog_changed {
        " · catalog changed after the measurement"
    } else {
        ""
    };
    format!(
        "<span class=\"tag {tag}\">{label}</span>{reason}<br>Last run: <code>{}</code> · {} ms",
        shown(&status["generatedAt"]),
        shown(&status["durationMs"])
    )
}

fn href(source: &Value) -> Option<&str> {
    let href = source["href"].as_str()?;
    let rest = href
        .strip_prefix("https://")
        .or_else(|| href.strip_prefix("http://"))?;
    (!rest.is_empty()
        && !rest.starts_with(['/', '?', '#'])
        && !href.chars().any(|ch| ch.is_control() || ch.is_whitespace()))
    .then_some(href)
}

fn feed_tag(id: &str, status: Option<&Value>) -> String {
    let id = html_text(id);
    let Some(status) = status else {
        return format!("<span class=\"tag tag-neutral\">{id}: no data</span>");
    };
    let state = text(&status["state"], "");
    let error = status["error"].as_str();
    if state == "skipped" {
        return format!(
            "<span class=\"tag tag-neutral\" title=\"{}\">{id}: skipped</span>",
            html_text(error.unwrap_or("fetch disabled"))
        );
    }
    if state == "error" || error.is_some_and(|error| !error.is_empty()) {
        return format!(
            "<span class=\"tag tag-warning\" title=\"{}\">{id}: source unavailable</span>",
            html_text(error.unwrap_or("source error"))
        );
    }
    format!(
        "<span class=\"tag tag-info\" title=\"Fetched {}\">{id}: {} rules</span>",
        html_text(text(&status["fetchedAt"], "time unknown")),
        shown(&status["ruleCount"])
    )
}

fn source_evidence(catalog: &Value, status: &Value) -> String {
    let observations = by_id(&status["feeds"]);
    list(&catalog["sources"]).iter().map(|source| {
        let repository = shown(&source["repository"]);
        let source_name = href(source).map_or_else(|| format!("<code>{repository}</code>"), |url| {
            format!("<a href=\"{}\" target=\"_blank\" rel=\"noopener noreferrer\"><code>{repository}</code></a>", html_text(url))
        });
        let feeds = list(&source["feeds"]).iter().map(|feed| {
            let id = text(&feed["id"], "");
            feed_tag(id, observations.get(id).copied())
        }).collect::<Vec<_>>().join(" ");
        format!("<div>{source_name} · reference source · refresh {}h<br>{feeds}</div>", shown(&source["refreshHours"]))
    }).collect()
}

fn lanes<'a>(catalog: &'a Value, status: &'a Value) -> Vec<Lane<'a>> {
    let base = [
        Lane {
            id: "lan_consumer",
            label: "LAN router DNS + HTTPS".into(),
            description: format!(
                "Router DNS {}, followed by HTTPS from the probe host; requires HTTP 2xx–3xx",
                catalog["lanDnsServer"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .unwrap_or("10.77.0.10")
            ),
        },
        Lane {
            id: "direct_ru",
            label: "RU direct".into(),
            description: "HTTPS from the Russian exit without a bypass".into(),
        },
        Lane {
            id: "lan_sni",
            label: format!("LAN Smart Edge {}", text(&catalog["lanEdgeIp"], "")),
            description: "Local SNI gateway; available inside the LAN only".into(),
        },
    ];
    let public = list(&catalog["publicEdges"]).iter().map(|edge| Lane {
        id: text(&edge["id"], ""),
        label: format!("{} · Remote Edge", text(&edge["label"], "")),
        description: format!(
            "Public Smart Edge {}; a web-front probe does not mean DPI bypass",
            text(&edge["ip"], "")
        ),
    });
    let proxies = list(&catalog["lanProxies"]).iter().map(|proxy| Lane {
        id: text(&proxy["id"], ""),
        label: text(&proxy["label"], "").into(),
        description: format!(
            "Separate HTTP proxy lane {}; not merged with the SNI probe",
            text(&proxy["url"], "")
        ),
    });
    let catalog_lanes = base
        .into_iter()
        .chain(public)
        .chain(proxies)
        .collect::<Vec<_>>();
    let definitions = list(&status["laneDefinitions"]);
    if definitions.is_empty() {
        return catalog_lanes;
    }
    definitions
        .iter()
        .map(|lane| {
            let id = text(&lane["id"], "");
            let description = catalog_lanes
                .iter()
                .rev()
                .find(|lane| lane.id == id)
                .map_or_else(
                    || format!("Separate {} probe lane", text(&lane["kind"], "")),
                    |lane| lane.description.clone(),
                );
            Lane {
                id,
                label: text(&lane["label"], "").into(),
                description,
            }
        })
        .collect()
}

fn lane_result<'a>(row: &'a Value, lane: &str) -> Option<&'a Value> {
    row["lanes"].get(lane).filter(|value| !value.is_null())
}

fn row_html(service: &Value, status: &Value, lanes: &[Lane<'_>], edge_ip: &str) -> String {
    let route = match service["route"].as_str() {
        Some("local-proxy") => format!("<span class=\"tag tag-warning\">LAN only</span><br><small style=\"color:var(--text-muted)\">via Smart Edge {}</small>", html_text(edge_ip)),
        Some("proxy") => "<span class=\"tag tag-info\">LAN + Remote Smart Edge</span>".into(),
        _ => "<span class=\"tag tag-neutral\">Observation only</span>".into(),
    };
    let cells = lanes
        .iter()
        .map(|lane| format!("<td>{}</td>", probe_cell(lane_result(status, lane.id))))
        .collect::<String>();
    let feeds = list(&status["externalFeeds"]);
    let feeds = if feeds.is_empty() {
        "<span class=\"tag tag-neutral\">no root matches</span>".into()
    } else {
        feeds
            .iter()
            .map(|feed| format!("<span class=\"tag tag-info\">{}</span>", shown(feed)))
            .collect::<Vec<_>>()
            .join(" ")
    };
    fill(
        ROW,
        &[
            ("@@LABEL@@", &shown(&service["label"])),
            ("@@RESTRICTION@@", &shown(&service["restriction"])),
            (
                "@@DOMAIN_COUNT@@",
                &list(&service["domains"]).len().to_string(),
            ),
            (
                "@@DOMAINS@@",
                &html_text(&joined(&service["domains"], ", ")),
            ),
            ("@@ROUTE@@", &route),
            ("@@CELLS@@", &cells),
            ("@@FEEDS@@", &feeds),
        ],
    )
}

pub(super) fn restricted_section(input: SmartDnsRestricted<'_>) -> Result<String, &'static str> {
    let Some(view) = input.view else {
        return Ok(String::new());
    };
    let catalog = &view["catalog"];
    if ["services", "sources", "publicEdges", "lanProxies"]
        .into_iter()
        .any(|key| !catalog[key].is_array())
    {
        return Err("incomplete restricted service catalog view");
    }
    let status = &view["status"];
    let service_rows = by_id(&status["rows"]);
    let services = list(&catalog["services"]);
    let lanes = lanes(catalog, status);
    let get_row = |service: &Value| {
        service_rows
            .get(text(&service["id"], ""))
            .copied()
            .unwrap_or(&Value::Null)
    };
    let subsection = |local, title| {
        let rows = services
            .iter()
            .filter(|service| (service["route"] == "local-proxy") == local)
            .collect::<Vec<_>>();
        if rows.is_empty() {
            return String::new();
        }
        let header = format!("<tr><th colspan=\"{}\" style=\"text-align:left;background:var(--bg-elevated)\">{title} · {}</th></tr>", lanes.len()+3, rows.len());
        let rows = rows
            .into_iter()
            .map(|row| row_html(row, get_row(row), &lanes, text(&catalog["lanEdgeIp"], "")))
            .collect::<String>();
        [header, rows].concat()
    };
    let summary = if status.is_null() {
        String::new()
    } else {
        lanes
            .iter()
            .map(|lane| {
                let label = html_text(&lane.label);
                let summary = &status["summary"][lane.id];
                if summary.is_object() {
                    format!(
                        "{label}: <strong>{}</strong> stable, {} flaky, {} unreachable, {} skipped",
                        shown(&summary["stable"]),
                        shown(&summary["flaky"]),
                        shown(&summary["down"]),
                        shown(&summary["skipped"])
                    )
                } else {
                    let (measured, reachable) = services
                        .iter()
                        .filter_map(|service| lane_result(get_row(service), lane.id))
                        .filter(|result| natural(&result["attempts"]) > 0)
                        .fold((0, 0), |(measured, reachable), result| {
                            (
                                measured + 1,
                                reachable + usize::from(result["reachable"] == true),
                            )
                        });
                    format!("{label}: <strong>{reachable}/{measured}</strong> available")
                }
            })
            .collect::<Vec<_>>()
            .join(" · ")
    };
    let headings = lanes
        .iter()
        .map(|lane| {
            format!(
                "<th title=\"{}\">{}</th>",
                html_text(&lane.description),
                html_text(&lane.label)
            )
        })
        .collect::<String>();
    Ok(fill(
        SECTION,
        &[
            ("@@SOURCES@@", &source_evidence(catalog, status)),
            ("@@META@@", &status_meta(status, catalog, &input)),
            ("@@LANE_SUMMARY@@", &summary),
            ("@@HEADINGS@@", &headings),
            (
                "@@LOCAL@@",
                &subsection(true, "LAN only: traffic uses the local Smart Edge"),
            ),
            (
                "@@OTHER@@",
                &subsection(false, "Remote Smart Edge / observation"),
            ),
        ],
    ))
}

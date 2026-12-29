use super::*;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

pub(super) async fn public_edges() -> Result<Value, Error> {
    let path = std::env::var_os("VPN_PANEL_INFRA_CONFIG")
        .filter(|p| !p.is_empty())
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            let private = std::path::PathBuf::from("private/infrastructure.json");
            if private.exists() {
                private
            } else {
                "config/infrastructure.example.json".into()
            }
        });
    let config = catalog::load(&path)
        .await
        .ok()
        .flatten()
        .ok_or_else(|| failure("Cannot read infrastructure configuration"))?;
    let registry = config["vpsRegistry"]
        .as_array()
        .ok_or_else(|| failure("Missing VPS registry"))?;
    Ok(Value::Array(
        registry
            .iter()
            .map(|v| {
                json!({
                    "id":format!("{}_sni",s(&v["id"])),
                    "label":format!("{} SNI",s(&v["label"])),
                    "ip":v["publicIp"]
                })
            })
            .collect(),
    ))
}

fn repository(v: &Value) -> bool {
    s(v).split_once('/').is_some_and(|(owner, repo)| {
        [owner, repo].iter().all(|x| {
            !x.is_empty()
                && x.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c))
        })
    })
}
fn text(v: &Value) -> bool {
    !s(v).trim().is_empty()
}
fn time(v: &Value) -> bool {
    catalog::timestamp(s(v)).is_ok()
}
fn https(v: &Value) -> bool {
    url::Url::parse(s(v)).is_ok_and(|u| u.scheme() == "https")
}
fn unique<'a>(mut items: impl Iterator<Item = &'a Value>) -> bool {
    let mut seen = HashSet::new();
    items.all(|v| text(&v["id"]) && seen.insert(s(&v["id"])))
}
fn valid_route(v: &Value) -> bool {
    matches!(s(v), "local-proxy" | "proxy" | "vusa-proxy" | "monitor")
}
pub(super) fn valid_catalog(v: &Value) -> bool {
    let sources = list(&v["sources"]);
    let edges = list(&v["publicEdges"]);
    let proxies = list(&v["lanProxies"]);
    let services = list(&v["services"]);
    let ip = |x: &Value| s(x).parse::<IpAddr>().is_ok();
    v["schemaVersion"] == 1
        && time(&v["updatedAt"])
        && text(&v["description"])
        && ip(&v["lanEdgeIp"])
        && v.get("lanDnsServer").map_or(true, ip)
        && [sources, edges, proxies, services]
            .iter()
            .all(|xs| !xs.is_empty() && unique(xs.iter()))
        && unique(edges.iter().chain(proxies))
        && edges.iter().all(|x| text(&x["label"]) && ip(&x["ip"]))
        && proxies.iter().all(|x| {
            text(&x["label"])
                && url::Url::parse(s(&x["url"]))
                    .is_ok_and(|u| matches!(u.scheme(), "http" | "https"))
        })
        && unique(sources.iter().flat_map(|x| list(&x["feeds"])))
        && sources.iter().all(|x| {
            x["role"] == "evidence-only"
                && https(&x["homepage"])
                && repository(&x["repository"])
                && x["refreshHours"].as_u64().unwrap_or(0) > 0
                && !list(&x["feeds"]).is_empty()
                && list(&x["feeds"])
                    .iter()
                    .all(|f| https(&f["url"]) && repository(&f["repository"]))
        })
        && services.iter().all(|x| {
            valid_route(&x["route"])
                && text(&x["restriction"])
                && https(&x["probeUrl"])
                && url::Url::parse(s(&x["probeUrl"])).ok().is_some_and(|u| {
                    u.host_str().is_some_and(|host| {
                        list(&x["domains"]).iter().any(|d| {
                            host == s(d)
                                || host.ends_with(&format!(".{}", s(d)))
                                || s(d).ends_with(&format!(".{host}"))
                        })
                    })
                })
        })
        && catalog::legacy(v.clone()).is_ok_and(|doc| catalog::valid_draft(&doc))
}
fn numbers(v: &Value, keys: &[&str]) -> bool {
    keys.iter().all(|k| v[*k].is_u64())
}
fn diagnostic(v: &Value) -> bool {
    v["reachable"].is_boolean()
        && v.get("httpCode").is_some_and(|x| x.is_null() || x.is_u64())
        && v.get("latencyMs")
            .is_some_and(|x| x.is_null() || x.as_f64().is_some_and(|n| n >= 0.))
        && ["remoteIp", "error"]
            .iter()
            .all(|k| v.get(*k).is_some_and(|x| x.is_null() || x.is_string()))
}
fn result(v: &Value) -> bool {
    diagnostic(v)
        && matches!(s(&v["stability"]), "stable" | "flaky" | "down" | "skipped")
        && numbers(v, &["attempts", "successes"])
        && v["successes"].as_u64() <= v["attempts"].as_u64()
        && (v["attempts"] == 0) == (v["stability"] == "skipped")
        && v["evidence"].as_array().is_some_and(|a| {
            v["attempts"] == a.len()
                && a.iter().all(|x| {
                    diagnostic(x)
                        && time(&x["startedAt"])
                        && numbers(x, &["attempt", "durationMs"])
                        && x["attempt"] != 0
                        && x.get("curlExitCode")
                            .is_some_and(|n| n.is_null() || n.is_u64())
                })
        })
}
fn valid_status(v: &Value) -> bool {
    let lanes = list(&v["laneDefinitions"]);
    let rows = list(&v["rows"]);
    v["schemaVersion"] == 2
        && time(&v["generatedAt"])
        && time(&v["catalogUpdatedAt"])
        && v["durationMs"].is_u64()
        && v["observationalOnly"] == true
        && v["run"]["probes"].is_boolean()
        && v["run"]["externalFeeds"].is_boolean()
        && numbers(&v["run"], &["attempts", "laneConcurrency"])
        && numbers(
            &v["sourceSummary"],
            &["configured", "fetched", "failed", "skipped", "rules"],
        )
        && v["feeds"].as_array().is_some_and(|fs| {
            fs.iter().all(|f| {
                text(&f["id"])
                    && https(&f["url"])
                    && matches!(s(&f["state"]), "ok" | "error" | "skipped")
                    && numbers(f, &["durationMs", "ruleCount"])
                    && f.get("fetchedAt").is_some_and(|x| x.is_null() || time(x))
                    && f.get("error").is_some_and(|x| x.is_null() || x.is_string())
            })
        })
        && !lanes.is_empty()
        && unique(lanes.iter())
        && lanes.iter().all(|l| {
            text(&l["label"])
                && matches!(s(&l["kind"]), "direct" | "sni" | "http-proxy" | "consumer")
                && numbers(
                    &v["summary"][s(&l["id"])],
                    &[
                        "reachable",
                        "stable",
                        "flaky",
                        "down",
                        "skipped",
                        "total",
                        "attempts",
                        "successes",
                    ],
                )
        })
        && v["rows"].is_array()
        && unique(rows.iter())
        && rows.iter().all(|r| {
            text(&r["label"])
                && text(&r["restriction"])
                && valid_route(&r["route"])
                && r["externalFeeds"]
                    .as_array()
                    .is_some_and(|a| a.iter().all(Value::is_string))
                && r["lanes"].as_object().is_some_and(|m| {
                    m.iter()
                        .all(|(k, x)| lanes.iter().any(|l| l["id"] == *k) && result(x))
                })
        })
}
fn probe(v: &Value) -> String {
    let badge = |tag: &str, title: &str, label: &str| {
        format!(
            r#"<span class="tag tag-{tag}" title="{}">{label}</span>"#,
            h(title)
        )
    };
    if v.is_null() {
        return badge("neutral", "No result for this lane", "no measurement");
    }
    let title = v["error"].as_str().unwrap_or("no diagnostic message");
    let attempts = format!(" · {}/{} attempts", e(&v["successes"]), e(&v["attempts"]));
    match s(&v["stability"]) {
        "skipped" => badge("neutral", title, "skipped"),
        "flaky" => badge("warning", title, &format!("flaky{attempts}")),
        "down" => badge("error", title, &format!("unreachable{attempts}")),
        "stable" if v["reachable"] == true => {
            let code = v["httpCode"]
                .as_u64()
                .map_or_else(|| "TLS/HTTP available".into(), |n| format!("HTTP {n}"));
            let latency = if v["latencyMs"].is_number() {
                format!(" · {} ms", e(&v["latencyMs"]))
            } else {
                String::new()
            };
            let remote = if text(&v["remoteIp"]) {
                format!(" · remote {}", s(&v["remoteIp"]))
            } else {
                String::new()
            };
            badge(
                "success",
                &format!("Available{remote}"),
                &format!("stable · {code}{latency}"),
            )
        }
        x => badge(
            "neutral",
            &format!("Unknown or contradictory state: {x}"),
            "no measurement",
        ),
    }
}

fn sources(c: &Value, status: &Value) -> String {
    list(&c["sources"]).iter().map(|src|{
 let feeds=join(list(&src["feeds"]).iter().map(|f|{
 let id=e(&f["id"]);
 let Some(v)=list(&status["feeds"]).iter().rev().find(|x|x["id"]==f["id"]) else{return format!(r#"<span class="tag tag-neutral">{id}: no data</span>"#)};
 let (tag,title,label)=if v["state"]=="skipped"{("neutral",h(v["error"].as_str().unwrap_or("fetch disabled")),"skipped".into())}else if v["state"]=="error"||text(&v["error"]){("warning",h(v["error"].as_str().unwrap_or("source error")),"source unavailable".into())}else{("info",format!("Fetched {}",h(v["fetchedAt"].as_str().unwrap_or("time unknown"))),format!("{} rules",e(&v["ruleCount"])))};
 format!(r#"<span class="tag tag-{tag}" title="{title}">{id}: {label}</span>"#)
 })," ");
 format!(r#"<div><a href="{}" target="_blank" rel="noopener noreferrer"><code>{}</code></a> · reference source · refresh {}h<br>{feeds}</div>"#,e(&src["homepage"]),e(&src["repository"]),e(&src["refreshHours"]))
 }).collect::<Vec<_>>().concat()
}
fn meta(c: &Value, v: &Value, failed: bool, now: i64) -> String {
    if failed {
        return r#"<span class="tag tag-warning">status file error</span><br><span>Could not read the runtime status; the catalog is shown without measurements.</span>"#.into();
    }
    if v.is_null() {
        return r#"<span class="tag tag-neutral" title="Waiting for the first scheduled probe.">no measurement</span><br><span>The first probe has not run yet.</span>"#.into();
    }
    let age = now - catalog::timestamp(s(&v["generatedAt"])).unwrap_or_default();
    let reason = if age < -300000 {
        " · invalid time"
    } else if v["catalogUpdatedAt"] != c["updatedAt"] {
        " · catalog changed after the measurement"
    } else {
        ""
    };
    let (tag, label) = if age > 5400000 || !reason.is_empty() {
        ("warning", "stale")
    } else {
        ("success", "up to date")
    };
    format!(
        r#"<span class="tag tag-{tag}">{label}</span>{reason}<br>Last run: <code>{}</code> · {} ms"#,
        e(&v["generatedAt"]),
        e(&v["durationMs"])
    )
}
struct Lane {
    id: String,
    label: String,
    description: String,
}
fn lanes(c: &Value, status: &Value) -> Vec<Lane> {
    let lan = s(&c["lanEdgeIp"]);
    let dns = s(&c["lanDnsServer"]);
    let mut lanes = vec![
        Lane {
            id: "lan_consumer".into(),
            label: "LAN router DNS + HTTPS".into(),
            description: format!(
                "Router DNS {dns}, followed by HTTPS from the probe host; requires HTTP 2xx–3xx"
            ),
        },
        Lane {
            id: "direct_ru".into(),
            label: "RU direct".into(),
            description: "HTTPS from the Russian exit without a bypass".into(),
        },
        Lane {
            id: "lan_sni".into(),
            label: format!("LAN Smart Edge {lan}"),
            description: "Local SNI gateway; available inside the LAN only".into(),
        },
    ];
    lanes.extend(list(&c["publicEdges"]).iter().map(|t| Lane {
        id: s(&t["id"]).into(),
        label: format!("{} · Remote Edge", s(&t["label"])),
        description: format!(
            "Public Smart Edge {}; a web-front probe does not mean DPI bypass",
            s(&t["ip"])
        ),
    }));
    lanes.extend(list(&c["lanProxies"]).iter().map(|t| Lane {
        id: s(&t["id"]).into(),
        label: s(&t["label"]).into(),
        description: format!(
            "Separate HTTP proxy lane {}; not merged with the SNI probe",
            s(&t["url"])
        ),
    }));
    if status.is_null() {
        return lanes;
    }
    list(&status["laneDefinitions"])
        .iter()
        .map(|l| Lane {
            id: s(&l["id"]).into(),
            label: s(&l["label"]).into(),
            description: lanes
                .iter()
                .find(|x| l["id"] == x.id)
                .map(|x| x.description.clone())
                .unwrap_or_else(|| format!("Separate {} probe lane", s(&l["kind"]))),
        })
        .collect()
}
fn row(v: &Value, r: &Value, lanes: &[Lane], ip: &Value) -> String {
    let badge = match s(&v["route"]) {
        "local-proxy" => format!(
            r#"<span class="tag tag-warning">LAN only</span><br><small style="color:var(--text-muted)">via Smart Edge {}</small>"#,
            e(ip)
        ),
        "proxy" => r#"<span class="tag tag-info">LAN + Remote Smart Edge</span>"#.into(),
        _ => r#"<span class="tag tag-neutral">Observation only</span>"#.into(),
    };
    let cells = lanes
        .iter()
        .map(|l| format!("<td>{}</td>", probe(&r["lanes"][&l.id])))
        .collect::<Vec<_>>()
        .concat();
    let feeds = join(
        list(&r["externalFeeds"])
            .iter()
            .map(|f| format!(r#"<span class="tag tag-info">{}</span>"#, e(f))),
        " ",
    );
    let feeds = if feeds.is_empty() {
        r#"<span class="tag tag-neutral">no root matches</span>"#
    } else {
        &feeds
    };
    let domains = list(&v["domains"]);
    format!(
        r#"<tr><td><strong>{}</strong><br><small style="color:var(--text-muted)">{}</small><details><summary style="font-size:11px">reviewed domain groups ({})</summary><code style="font-size:11px">{}</code></details></td><td>{badge}</td>{cells}<td>{feeds}</td></tr>"#,
        e(&v["label"]),
        e(&v["restriction"]),
        domains.len(),
        join(domains.iter().map(e), ", ")
    )
}
pub(super) fn render(c: &Value, status: Result<Option<Value>, StatusCode>, now: i64) -> String {
    let (v, failed) = match status {
        Ok(Some(v)) if valid_status(&v) => (v, false),
        Ok(None) => (Value::Null, false),
        _ => {
            eprintln!("Could not load restricted-services probe status");
            (Value::Null, true)
        }
    };
    let lanes = lanes(c, &v);
    let headers = lanes
        .iter()
        .map(|l| format!(r#"<th title="{}">{}</th>"#, h(&l.description), h(&l.label)))
        .collect::<Vec<_>>()
        .concat();
    let summary = if v.is_null() {
        String::new()
    } else {
        join(
            lanes.iter().map(|l| {
                let x = &v["summary"][&l.id];
                format!(
                    "{}: <strong>{}</strong> stable, {} flaky, {} unreachable, {} skipped",
                    h(&l.label),
                    e(&x["stable"]),
                    e(&x["flaky"]),
                    e(&x["down"]),
                    e(&x["skipped"])
                )
            }),
            " · ",
        )
    };
    let rows = list(&v["rows"])
        .iter()
        .map(|r| (s(&r["id"]), r))
        .collect::<HashMap<_, _>>();
    let section = |local: bool, title: &str| {
        let items = list(&c["services"])
            .iter()
            .filter(|x| (x["route"] == "local-proxy") == local)
            .collect::<Vec<_>>();
        if items.is_empty() {
            return String::new();
        }
        let body = items
            .iter()
            .map(|x| {
                row(
                    x,
                    rows.get(s(&x["id"])).copied().unwrap_or(&Value::Null),
                    &lanes,
                    &c["lanEdgeIp"],
                )
            })
            .collect::<String>();
        format!(
            r#"<tr><th colspan="{}" style="text-align:left;background:var(--bg-elevated)">{title} · {}</th></tr>{body}"#,
            lanes.len() + 3,
            items.len()
        )
    };
    format!(
        include_str!("restricted.html"),
        sources = sources(c, &v),
        meta = meta(c, &v, failed, now),
        summary = summary,
        headers = headers,
        lan = section(true, "LAN only: traffic uses the local Smart Edge"),
        other = section(false, "Remote Smart Edge / observation")
    )
}

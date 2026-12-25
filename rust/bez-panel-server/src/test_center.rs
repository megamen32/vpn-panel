use bez_panel_server::presentation::{admin_page, html_text as escape};
use serde_json::Value;
fn text(v: &Value, k: &str) -> String {
    escape(v[k].as_str().unwrap_or_default())
}
fn count(v: &Value, k: &str) -> u64 {
    v[k].as_u64().unwrap_or(0)
}
fn metric(v: &Value, k: &str, unit: &str) -> String {
    v[k].as_f64()
        .map_or_else(|| "—".into(), |x| format!("{x} {unit}"))
}
fn state(v: &Value) -> (&'static str, &'static str) {
    let pass = count(v, "pass_count");
    if v["pass_count"].is_null() {
        ("unknown", "unchecked")
    } else if pass > 0 && pass >= count(v, "fail_count") {
        ("ok", "OK")
    } else {
        ("fail", "failed")
    }
}
fn selector(kind: &str, title: &str, reset: &str, rows: String) -> String {
    format!(
        r#"<section class="card test-card" id="test-{kind}"><div class="card-header test-section-header"><h3>{title}</h3><button class="btn btn-quiet btn-sm" type="button" onclick="resetTest{reset}()">Reset to default</button></div><div class="test-target-grid">{rows}</div></section>"#
    )
}
fn option(v: &Value, target: bool) -> String {
    let id = text(v, "id");
    let label = text(v, "label");
    let enabled = v["enabled"] != false;
    if target {
        let runner = if v["runner"] == "android-adb" {
            "ADB".to_owned()
        } else if v["mode"] == "native" {
            "SSH · native".to_owned()
        } else {
            format!("SSH · {}", text(v, "engine"))
        };
        let (attr, action) = if enabled {
            ("checked", "Pause")
        } else {
            ("disabled", "Resume")
        };
        format!(
            r#"<div class="test-target-option"><label><input type="checkbox" id="test-target-{id}" data-test-target-id="{id}" {attr}><span><strong>{label}</strong><small>{runner}</small></span></label><button class="btn btn-quiet btn-sm" id="test-target-pause-{id}" data-id="{id}" type="button" onclick="setTestTargetEnabled(this.dataset.id, {})">{action}</button></div>"#,
            !enabled
        )
    } else {
        let attr = if id == "telegram" {
            " checked disabled"
        } else if enabled {
            " checked"
        } else {
            ""
        };
        format!(
            r#"<label class="test-target-option"><input type="checkbox" id="test-check-{id}" data-test-check-id="{id}"{attr}><span><strong>{label}</strong><small>{}</small></span></label>"#,
            text(v, "url")
        )
    }
}
fn tile(v: &Value) -> String {
    let id = text(v, "id");
    let (state, badge) = state(v);
    let pass = count(v, "pass_count");
    let fail = count(v, "fail_count");
    let bad = v["sites"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|s| s["ok"] == false)
        .map(|s| text(s, "label"))
        .collect::<Vec<_>>()
        .join(", ");
    let detail = if !bad.is_empty() {
        format!("Failed: {bad}")
    } else if fail > 0 {
        format!("Failed: {fail} of {} checks did not pass", pass + fail)
    } else if state == "unknown" {
        "Not checked".into()
    } else {
        format!("Passed: {pass} of {} checks", pass + fail)
    };
    format!(
        r#"<label class="test-target-option test-tile-{state}" id="test-tile-{id}"><input type="checkbox" id="test-endpoint-{id}" data-test-endpoint-id="{id}" checked><span><strong>{}</strong><small>{id}</small><span class="test-tile-state">{badge}</span><span class="test-tile-detail">{detail}</span><span class="test-tile-time">Last check: {}</span></span></label>"#,
        text(v, "label"),
        escape(v["checked"].as_str().unwrap_or("never"))
    )
}
fn row(id: &str, label: &str, cells: String) -> String {
    format!(
        r#"<tr class="endpoint-clickable" data-endpoint-id="{id}" role="button" tabindex="0" onclick="openEndpointDetail(this.dataset.endpointId)" onkeydown="if(event.key==='Enter'||event.key===' '){{event.preventDefault();this.click()}}"><td><strong>{label}</strong><div class="endpoint-id">{id}</div></td>{cells}</tr>"#
    )
}
fn table(head: &str, rows: String) -> String {
    let titles = head
        .split('|')
        .map(|s| format!("<th>{s}</th>"))
        .collect::<Vec<_>>()
        .concat();
    format!(
        r#"<div class="table-scroll"><table class="endpoint-table"><thead><tr>{titles}</tr></thead><tbody>{rows}</tbody></table></div>"#
    )
}
fn score(v: &Value) -> Option<f64> {
    let reliability = v["score"].as_f64()?;
    let n = ((2000. - v["telegram_median_ms"].as_f64().unwrap_or(250.)) / 1750.).clamp(0., 1.);
    Some((reliability * (0.35 + 0.65 * n.sqrt()) * 10.).round() / 10.)
}
fn ranking(endpoints: &[Value], scores: &[Value]) -> String {
    let mut sorted = scores.iter().map(|v| (v, score(v))).collect::<Vec<_>>();
    sorted.sort_by(|(a, x), (b, y)| {
        (count(b, "effective_observations") >= 20)
            .cmp(&(count(a, "effective_observations") >= 20))
            .then_with(|| y.partial_cmp(x).unwrap_or(std::cmp::Ordering::Equal))
    });
    let body = if sorted.is_empty() {
        "No completed endpoint checks yet.".to_owned()
    } else {
        table("Endpoint|Score|Passed|Runner errors|Median|P95|Status",sorted.into_iter().map(|(v,s)|{
        let id=text(v,"endpoint_id");let label=endpoints.iter().find(|e|e["id"]==v["endpoint_id"]).map_or_else(||id.clone(),|e|text(e,"label"));
        let total=count(v,"effective_observations");
        let status=match s{None=>"No reliable score",_ if total<20=>"Not enough data",Some(x) if x<50.=>"Low score",Some(x) if x<90.=>"Backup candidate",_=>"Recommended"};
        row(&id,&label,format!("<td>{}</td><td>{} / {total}</td><td>{}</td><td>{}</td><td>{}</td><td>{status}</td>",s.map_or_else(||"—".into(),|x|format!("{x:.1}%")),count(v,"passed"),count(v,"runner_errors"),metric(v,"telegram_median_ms","ms"),metric(v,"telegram_p95_ms","ms")))
    }).collect())
    };
    format!(
        r#"<section class="card test-card" id="endpoint-scores"><h3>Score over 3 days</h3>{body}</section>"#
    )
}
pub(super) fn render(mut endpoints: Vec<Value>, plan: &Value, scores: &[Value]) -> String {
    endpoints.sort_by_key(|v| match state(v).0 {
        "fail" => 0,
        "unknown" => 1,
        _ => 2,
    });
    let total = endpoints.len();
    let statuses = |k: &str| endpoints.iter().filter(|v| state(v).0 == k).count();
    let working = statuses("ok");
    let failed = statuses("fail");
    let unknown = statuses("unknown");
    let sum = |k: &str| endpoints.iter().map(|v| count(v, k)).sum::<u64>();
    let pass = sum("pass_count");
    let fail = sum("fail_count");
    let (class, verdict) = if failed + fail as usize > 0 {
        ("fail", "Failures found")
    } else if working > 0 {
        ("ok", "All alive")
    } else {
        ("none", "No results yet")
    };
    let link = endpoints
        .iter()
        .find(|v| state(v).0 == "fail" && v["enabled"] == true)
        .map_or_else(
            || format!("{failed} failed"),
            |v| {
                format!(
                    r##"<a class="test-status-link" href="#test-tile-{}">{failed} failed</a>"##,
                    text(v, "id")
                )
            },
        );
    let last = escape(
        endpoints
            .iter()
            .filter_map(|v| v["checked"].as_str())
            .max()
            .unwrap_or("never"),
    );
    let fact = |label: &str, class: &str, value: &str, below: &str| {
        format!(
            r#"<div class="test-status-fact"><span class="test-status-label">{label}</span><span class="test-status-value{class}">{value}</span>{below}</div>"#
        )
    };
    let hint = |words: &str| format!(r#"<span class="test-status-hint">{words}</span>"#);
    let facts = [
        fact(
            "Last run",
            "",
            &last,
            r##"<a class="test-status-link" href="#recent-tests">Open the run history</a>"##,
        ),
        fact(
            "Checks passed",
            " ok",
            &pass.to_string(),
            &hint("individual checks that passed"),
        ),
        fact(
            "Checks failed",
            if fail > 0 { " fail" } else { "" },
            &fail.to_string(),
            &hint("individual checks that did not pass"),
        ),
        fact(
            "Endpoints",
            "",
            &format!("{working} ok · {link} · {unknown} unchecked"),
            &hint("endpoints by the result of the last run"),
        ),
    ]
    .concat();
    let bar = format!(
        r#"<section class="card test-status-bar" id="test-status-bar" data-verdict="{class}"><div class="test-status-verdict {class}">{verdict}</div><div class="test-status-facts">{facts}</div><p class="test-status-legend">Checks failed counts the individual checks that did not pass; the failed endpoints counter counts the endpoints whose overall result was FAILED.</p></section>"#
    );
    let options = |key: &str, target: bool| {
        plan[key]
            .as_array()
            .into_iter()
            .flatten()
            .map(|v| option(v, target))
            .collect()
    };
    let matrix=table("Endpoint|Type|State|Latency|Speed|Checks|Last check",endpoints.iter().map(|v|row(&text(v,"id"),&text(v,"label"),format!("<td>{} · {}</td><td>{}</td><td>{}</td><td>{}</td><td>{} passed · {} failed</td><td>{}</td>",text(v,"kind"),if v["enabled"]==true{"Enabled"}else{"Disabled"},state(v).1,metric(v,"latency_ms","ms"),metric(v,"speed_mbps","Mbps"),count(v,"pass_count"),count(v,"fail_count"),text(v,"checked")))).collect());
    let parts=[bar+&selector("endpoints","Endpoints","Endpoints",endpoints.iter().filter(|v|v["enabled"]==true).map(tile).collect()),selector("targets","Test targets","Targets",options("testTargets",true)),selector("checks","HTTP checks","Checks",options("httpChecks",false)),format!("<p>Endpoints in the catalog: {total} · Working now: {working} · Need attention: {}</p>",total-working),ranking(&endpoints,scores),matrix];
    let mut template = include_str!("presentation_assets/tests.html").split("__SLOT__");
    let body = parts
        .into_iter()
        .fold(template.next().unwrap().to_owned(), |s, part| {
            s + &part + template.next().unwrap()
        });
    admin_page("VPN Test Center", "/admin/tests", &body).replacen(
        "main-content ",
        "main-content test-dashboard-main",
        1,
    )
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    // Protects: the summary keeps the parts that the page's styles expect.
    #[test]
    fn the_summary_is_laid_out_in_facts() {
        let server = |state: &str, failed: u64| json!({"id": state, "label": state, "kind": "vless", "enabled": true, "last_ok": state == "ok", "status": state, "pass_count": 3, "fail_count": failed, "checked": "2026-12-25 10:00"});
        let page = super::render(vec![server("ok", 0)], &json!({}), &[]);
        assert_eq!(page.matches("test-status-fact\"").count(), 4, "{page}");
        assert!(page.contains(r#"<span class="test-status-value ok">3</span>"#));
        assert!(page.contains(r#"<span class="test-status-value">0</span>"#));
        assert!(page.contains("test-status-legend"));
        let page = super::render(vec![server("ok", 2)], &json!({}), &[]);
        assert!(page.contains(r#"<span class="test-status-value fail">2</span>"#));
    }
}

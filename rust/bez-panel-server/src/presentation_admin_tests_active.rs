//! Active legacy test-center presentation. Inputs are supplied by the
//! admitted admin data adapter. Browser actions remain the same endpoints;
//! this module does not claim their server-side ownership.
use super::admin_tests::admin_tests_fixture_html;
use super::admin_tests_chrome::admin_layout;
use super::admin_tests_native::{
    dashboard_sections, AdminTestsDashboardView, InvalidAdminTestsDashboard,
};
use crate::{
    admin_test_plan::AdminTestPlan,
    presentation_shell::{html_text, page},
};
use serde_json::Value;
use std::collections::BTreeMap;

const FRAME: &str = include_str!("presentation_assets/admin-tests-active-frame.html");
const ROW: &str = include_str!("presentation_assets/admin-tests-active-row.html");
const DEFAULT_CHECKS: &str = include_str!("presentation_assets/admin-tests-default-checks.json");
const DEFAULT_TARGETS: &str = include_str!("presentation_assets/admin-tests-default-targets.json");

#[derive(Clone, Copy)]
pub struct AdminTestScore<'a> {
    pub endpoint_id: &'a str,
    pub score: Option<f64>,
    pub passed: i32,
    pub effective_observations: i32,
    pub endpoint_failures: i32,
    pub runner_errors: i32,
    pub telegram_median_ms: Option<i32>,
}

fn safe_id(id: &str) -> bool {
    !id.is_empty()
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_-".contains(&b))
}
fn field<'a>(row: &'a Value, key: &str) -> Result<&'a str, InvalidAdminTestsDashboard> {
    row.get(key)
        .and_then(Value::as_str)
        .ok_or(InvalidAdminTestsDashboard)
}
fn selected(enabled: bool) -> &'static str {
    if enabled {
        " checked"
    } else {
        ""
    }
}
fn disabled(enabled: bool) -> &'static str {
    if enabled {
        ""
    } else {
        " disabled"
    }
}

fn render_checks(plan: &[Value]) -> Result<String, InvalidAdminTestsDashboard> {
    let defaults: Vec<Value> =
        serde_json::from_str(DEFAULT_CHECKS).expect("static legacy defaults");
    let values = if plan.is_empty() {
        defaults.as_slice()
    } else {
        plan
    };
    let rows = values.iter().map(|check| {
        let id = field(check,"id")?;
        if !safe_id(id) { return Err(InvalidAdminTestsDashboard); }
        let required = id == "telegram";
        let checked = check.get("enabled").and_then(Value::as_bool) != Some(false) || required;
        let label=html_text(field(check,"label")?);
        let url=html_text(field(check,"url")?);
        let required_note=if required {" · required"}else{""};
        Ok(format!(r#"<label class="test-target-option"><input type="checkbox" id="test-check-{id}" data-test-check-id="{id}"{}{disabled}><span><strong>{label}</strong><small>{url}{required_note}</small></span></label>"#,
            selected(checked),disabled=disabled(!required)))
    }).collect::<Result<Vec<_>,_>>()?.concat();
    Ok(format!(
        r#"<section class="card test-card" id="test-checks">
    <div class="card-header test-section-header">
      <div><h3>Check targets</h3><p>Pick the sites for the quick and the full health check. Reddit and Google 204 are off by default, but you can turn them on here.</p></div>
      <button class="btn btn-quiet btn-sm" type="button" onclick="resetTestChecks()">Reset to default</button>
    </div>
    <div class="test-target-grid">{rows}</div>
  </section>"#
    ))
}
fn render_targets(plan: &[Value]) -> Result<String, InvalidAdminTestsDashboard> {
    let defaults: Vec<Value> =
        serde_json::from_str(DEFAULT_TARGETS).expect("static legacy defaults");
    let values = if plan.is_empty() {
        defaults.as_slice()
    } else {
        plan
    };
    let rows=values.iter().map(|target|{
        let id=field(target,"id")?;
        if !safe_id(id){return Err(InvalidAdminTestsDashboard);}
        let runner=field(target,"runner")?;
        let mode=field(target,"mode")?;
        let engine=field(target,"engine")?;
        let runner_label=if runner=="android-adb"{"ADB".into()}else if mode=="native"{"SSH · native".into()}else{format!("SSH · {engine}")};
        let enabled=target.get("enabled").and_then(Value::as_bool)!=Some(false);
        let (state,action,toggle)=if enabled{("active","Pause","false")}else{("paused","Resume","true")};
        let label=html_text(field(target,"label")?);
        Ok(format!(r#"<div class="test-target-option"><label><input type="checkbox" id="test-target-{id}" data-test-target-id="{id}"{}{}><span><strong>{label}</strong><small>{} · {state}</small></span></label><button class="btn btn-quiet btn-sm" id="test-target-pause-{id}" type="button" onclick="setTestTargetEnabled('{id}', {toggle})">{action}</button></div>"#,selected(enabled),disabled(enabled),html_text(&runner_label)))
    }).collect::<Result<Vec<_>,_>>()?.concat();
    Ok(format!(
        r#"<section class="card test-card" id="test-targets">
    <div class="card-header test-section-header">
      <div><h3>Test sources</h3><p>Pick the allowed SSH/ADB targets. The hosts and the execution modes are set on the server, the browser sends only the ID.</p></div>
      <button class="btn btn-quiet btn-sm" type="button" onclick="resetTestTargets()">Reset to default</button>
    </div>
    <div class="test-target-grid">{rows}</div>
  </section>"#
    ))
}
fn render_endpoints(
    input: AdminTestsDashboardView<'_>,
) -> Result<String, InvalidAdminTestsDashboard> {
    let details: BTreeMap<_, _> = input.matrix.iter().map(|d| (d.endpoint_id, d)).collect();
    let rows=super::admin_tests::admin_test_endpoint_order(input.tests).into_iter().filter(|ep|ep.enabled).map(|ep|{
        if !safe_id(ep.id){return Err(InvalidAdminTestsDashboard);}
        let id=ep.id;
        let label=html_text(details.get(id).ok_or(InvalidAdminTestsDashboard)?.label);
        Ok(format!(r#"<label class="test-target-option" id="test-tile-{id}"><input type="checkbox" id="test-endpoint-{id}" data-test-endpoint-id="{id}" checked><span><strong>{label}</strong><small>{id}</small></span></label>"#))
    }).collect::<Result<Vec<_>,_>>()?.concat();
    Ok(format!(
        r#"<section class="card test-card" id="test-endpoints">
    <div class="card-header test-section-header">
      <div><h3>Test endpoints</h3><p>Pick the endpoints for the next manual run. All enabled endpoints are selected by default.</p></div>
      <button class="btn btn-quiet btn-sm" type="button" onclick="resetTestEndpoints()">Reset to default</button>
    </div>
    <div class="test-target-grid">{rows}</div>
  </section>"#
    ))
}

fn score_pill(score: &AdminTestScore<'_>) -> (&'static str, &'static str) {
    match score.score {
        None => ("unknown", "No reliable score"),
        Some(_) if score.effective_observations < 20 => ("unknown", "Not enough data"),
        Some(v) if v < 50.0 => ("error", "Not published to users"),
        Some(v) if v < 90.0 => ("warning", "Backup candidate"),
        Some(_) => ("ok", "Recommended"),
    }
}
fn score_text(value: f64) -> String {
    // Exact half-tenth ties representable in binary are quarters.
    // JS toFixed rounds the positive tie upward, not ties-to-even.
    let fraction = value.fract();
    if fraction == 0.25 || fraction == 0.75 {
        format!("{:.1}", (value * 10.0).round() / 10.0)
    } else {
        format!("{value:.1}")
    }
}
fn id_key(id: &str) -> Vec<u8> {
    id.bytes()
        .map(|b| match b {
            b'_' => 0,
            b'-' => 1,
            _ => b,
        })
        .collect()
}
fn render_scores(
    input: AdminTestsDashboardView<'_>,
    scores: &[AdminTestScore<'_>],
) -> Result<String, InvalidAdminTestsDashboard> {
    if scores
        .iter()
        .any(|s| !safe_id(s.endpoint_id) || s.score.is_some_and(|v| !v.is_finite()))
    {
        return Err(InvalidAdminTestsDashboard);
    }
    if scores.is_empty() {
        return Ok(r#"<section class="card test-card" id="endpoint-scores"><div class="card-header test-section-header"><div><h3>Score over 3 days</h3><p>No completed endpoint checks yet.</p></div></div></section>"#.into());
    }
    let mut scores = scores.to_vec();
    let reliable = |s: &AdminTestScore<'_>| s.score.is_some() && s.effective_observations >= 20;
    scores.sort_by(|l, r| {
        reliable(r)
            .cmp(&reliable(l))
            .then_with(|| match (l.score, r.score) {
                (Some(l), Some(r)) => r.partial_cmp(&l).expect("finite scores"),
                (Some(_), None) => std::cmp::Ordering::Less,
                (None, Some(_)) => std::cmp::Ordering::Greater,
                _ => std::cmp::Ordering::Equal,
            })
            .then_with(|| {
                l.telegram_median_ms
                    .unwrap_or(i32::MAX)
                    .cmp(&r.telegram_median_ms.unwrap_or(i32::MAX))
            })
            .then_with(|| id_key(l.endpoint_id).cmp(&id_key(r.endpoint_id)))
    });
    let labels: BTreeMap<_, _> = input
        .matrix
        .iter()
        .map(|d| (d.endpoint_id, d.label))
        .collect();
    let rows=scores.iter().enumerate().map(|(index,s)|{
        let (class,label)=score_pill(s);
        let disabled=if class=="error"{"score-row-disabled"}else{""};
        let id=s.endpoint_id;
        let name=html_text(labels.get(id).copied().unwrap_or(id));
        let score=s.score.map_or("—".into(),|v|format!("{}%",score_text(v)));
        let latency=s.telegram_median_ms.map_or("—".into(),|v|format!("{v} ms"));
        let rank=index+1;
        format!(r#"<tr class="score-row endpoint-clickable {disabled}" data-endpoint-id="{id}" role="button" tabindex="0" onclick="openEndpointDetail(this.dataset.endpointId)" onkeydown="if(event.key==='Enter'||event.key===' '){{event.preventDefault();openEndpointDetail(this.dataset.endpointId)}}">
      <td>{rank}</td>
      <td><strong>{name}</strong><div class="endpoint-id">{id}</div></td>
      <td><span class="score-value {class}">{score}</span></td>
      <td>{} / {}<div class="metric-sub">{} endpoint errors</div></td>
      <td>{latency}</td>
      <td>{} runner errors excluded</td>
      <td><span class="state-pill {class}"><span class="state-dot"></span>{label}</span></td>
    </tr>"#,s.passed,s.effective_observations,s.endpoint_failures,s.runner_errors)
    }).collect::<Vec<_>>().concat();
    Ok(format!(
        r#"<section class="card test-card" id="endpoint-scores">
    <div class="card-header test-section-header">
      <div><h3>Score over 3 days</h3><p>Ranked by eligible checks. Runner errors are counted separately and do not spoil the endpoint score.</p></div>
      <span class="section-kicker">Best on top</span>
    </div>
    <div class="score-note">An endpoint with a score below 50% and at least 20 effective checks is not published in the user subscriptions. It stays in the diagnostics for analysis.</div>
    <div class="table-scroll"><table class="endpoint-table score-table" aria-label="Endpoint score over the last 3 days">
      <thead><tr><th>#</th><th>Endpoint</th><th>Score</th><th>Passed</th><th>Telegram median</th><th>Runner</th><th>For users</th></tr></thead>
      <tbody>{rows}</tbody>
    </table></div>
  </section>"#
    ))
}
pub fn admin_tests_active_html(
    input: AdminTestsDashboardView<'_>,
    plan: &AdminTestPlan,
    scores: &[AdminTestScore<'_>],
) -> Result<String, InvalidAdminTestsDashboard> {
    admin_tests_active_html_with_speed(input, plan, scores, &BTreeMap::new())
}
pub fn admin_tests_active_html_with_speed(
    input: AdminTestsDashboardView<'_>,
    plan: &AdminTestPlan,
    scores: &[AdminTestScore<'_>],
    speed_text: &BTreeMap<&str, &str>,
) -> Result<String, InvalidAdminTestsDashboard> {
    let (summary, matrix) = dashboard_sections(input, ROW, Some(speed_text))?;
    let fields = [
        render_endpoints(input)?,
        render_targets(&plan.test_targets)?,
        render_checks(&plan.http_checks)?,
        summary,
        render_scores(input, scores)?,
        matrix,
    ];
    let mut result = String::new();
    let mut remaining = FRAME;
    for (i, value) in fields.iter().enumerate() {
        let marker = format!("__BEZ_ACTIVE_TESTS_{i}__");
        let (before, after) = remaining.split_once(&marker).expect("compiled marker");
        result.push_str(before);
        result.push_str(value);
        remaining = after;
    }
    result.push_str(remaining);
    let result = admin_tests_fixture_html(input.tests, &result);
    let layout = admin_layout("/admin/tests", &result).replacen(
        "<main class=\"main-content \">",
        "<main class=\"main-content test-dashboard-main\">",
        1,
    );
    Ok(page("VPN Test Center", &layout))
}

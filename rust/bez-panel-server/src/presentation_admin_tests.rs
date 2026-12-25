use crate::presentation_shell::html_text;
use std::collections::BTreeMap;

const STATUS: &str = include_str!("presentation_assets/admin-tests-status.html");

#[derive(Clone, Copy)]
pub struct AdminTestEndpoint<'a> {
    pub id: &'a str,
    pub enabled: bool,
}

#[derive(Clone, Copy)]
pub struct AdminTestHealth<'a> {
    pub endpoint_id: &'a str,
    pub passed: u32,
    pub failed: u32,
    /// Timestamp already parsed by the authorized data adapter.
    pub checked_at_ms: Option<i64>,
    /// Failed labels, with the old fallback to check code resolved.
    pub failed_labels: &'a [&'a str],
}

/// Authorized fixture view. It owns no session, IDs beyond endpoint labels,
/// handlers, credentials, or network effects.
#[derive(Clone, Copy)]
pub struct AdminTestsView<'a> {
    pub endpoints: &'a [AdminTestEndpoint<'a>],
    pub health: &'a [AdminTestHealth<'a>],
    pub now_ms: i64,
}

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
enum TileState {
    Failed,
    Unknown,
    Ok,
}

impl TileState {
    fn class(self) -> &'static str {
        match self {
            Self::Failed => "fail",
            Self::Unknown => "unknown",
            Self::Ok => "ok",
        }
    }
    fn badge(self) -> &'static str {
        match self {
            Self::Failed => "failed",
            Self::Unknown => "unchecked",
            Self::Ok => "OK",
        }
    }
}

fn tile_state(health: Option<&AdminTestHealth<'_>>) -> TileState {
    match health {
        None => TileState::Unknown,
        Some(h) if h.passed > 0 && h.passed >= h.failed => TileState::Ok,
        Some(_) => TileState::Failed,
    }
}

fn time_ago(now_ms: i64, checked_at_ms: i64) -> String {
    let mins = now_ms.saturating_sub(checked_at_ms).div_euclid(60_000);
    if mins < 1 {
        return "just now".into();
    }
    if mins < 60 {
        return format!("{mins}m ago");
    }
    let hours = mins / 60;
    if hours < 24 {
        return format!("{hours}h ago");
    }
    format!("{}d ago", hours / 24)
}

fn note(health: Option<&AdminTestHealth<'_>>, now_ms: i64) -> (String, String) {
    let Some(health) = health else {
        return (
            "No result yet — the endpoint was not checked in the last run".into(),
            "Last check: never".into(),
        );
    };
    let failed = health
        .failed_labels
        .iter()
        .copied()
        .filter(|label| !label.is_empty())
        .collect::<Vec<_>>();
    let total = u64::from(health.passed) + u64::from(health.failed);
    let detail = if !failed.is_empty() {
        format!("Failed: {}", failed.join(", "))
    } else if health.failed > 0 {
        format!("Failed: {} of {total} checks did not pass", health.failed)
    } else {
        format!("Passed: {} of {total} checks", health.passed)
    };
    let checked = health
        .checked_at_ms
        .map_or_else(|| "never".into(), |ms| time_ago(now_ms, ms));
    (detail, format!("Last check: {checked}"))
}

fn fields(template: &str, values: &[(&str, &str)]) -> String {
    let (mut output, rest) = values.iter().fold(
        (String::new(), template),
        |(mut html, remaining), &(marker, value)| {
            let (before, after) = remaining
                .split_once(marker)
                .expect("static admin tests field");
            html.push_str(before);
            html.push_str(value);
            (html, after)
        },
    );
    output.push_str(rest);
    output
}

fn status_bar(view: AdminTestsView<'_>, states: &[(AdminTestEndpoint<'_>, TileState)]) -> String {
    let ok = states.iter().filter(|(_, s)| *s == TileState::Ok).count();
    let failed = states
        .iter()
        .filter(|(_, s)| *s == TileState::Failed)
        .count();
    let unknown = states.len() - ok - failed;
    let passed_checks: u64 = view.health.iter().map(|h| u64::from(h.passed)).sum();
    let failed_checks: u64 = view.health.iter().map(|h| u64::from(h.failed)).sum();
    let latest = view
        .health
        .iter()
        .filter_map(|h| h.checked_at_ms)
        .max()
        .map_or_else(|| "never".into(), |ms| time_ago(view.now_ms, ms));
    let (class, label) = if failed != 0 || failed_checks != 0 {
        ("fail", "Failures found")
    } else if ok != 0 {
        ("ok", "All alive")
    } else {
        ("none", "No results yet")
    };
    let failed_counter = match states.iter().find(|(_, state)| *state == TileState::Failed) {
        Some((ep, _)) => format!(
            "<a class=\"test-status-link\" href=\"#test-tile-{}\">{failed} failed</a>",
            html_text(ep.id)
        ),
        None => format!("{failed} failed"),
    };
    fields(
        STATUS,
        &[
            ("__BEZ_TEST_VERDICT_CLASS__", class),
            ("__BEZ_TEST_VERDICT_CLASS__", class),
            ("__BEZ_TEST_VERDICT_LABEL__", label),
            ("__BEZ_TEST_LAST_RUN__", &latest),
            ("__BEZ_TEST_PASSED__", &passed_checks.to_string()),
            (
                "__BEZ_TEST_FAIL_CLASS__",
                if failed_checks != 0 { " fail" } else { "" },
            ),
            ("__BEZ_TEST_FAILED__", &failed_checks.to_string()),
            ("__BEZ_TEST_OK_ENDPOINTS__", &ok.to_string()),
            ("__BEZ_TEST_FAILED_ENDPOINTS__", &failed_counter),
            ("__BEZ_TEST_UNKNOWN_ENDPOINTS__", &unknown.to_string()),
        ],
    )
}

fn ordered<'a>(
    view: AdminTestsView<'a>,
) -> (
    BTreeMap<&'a str, &'a AdminTestHealth<'a>>,
    Vec<(AdminTestEndpoint<'a>, TileState)>,
) {
    let health: BTreeMap<_, _> = view
        .health
        .iter()
        .map(|record| (record.endpoint_id, record))
        .collect();
    let mut states: Vec<_> = view
        .endpoints
        .iter()
        .copied()
        .map(|endpoint| (endpoint, tile_state(health.get(endpoint.id).copied())))
        .collect();
    states.sort_by_key(|(_, state)| *state);
    (health, states)
}

/// The canonical order for the already-authorized dashboard adapter.
/// Unknown endpoints do not become failures; ties keep catalog order.
pub fn admin_test_endpoint_order<'a>(view: AdminTestsView<'a>) -> Vec<AdminTestEndpoint<'a>> {
    ordered(view)
        .1
        .into_iter()
        .map(|(endpoint, _)| endpoint)
        .collect()
}

/// Render the existing read-only test status card from authorized data.
pub fn admin_tests_status_html(view: AdminTestsView<'_>) -> String {
    status_bar(view, &ordered(view).1)
}

fn ensure_telegram_checked(dashboard: &mut String) {
    let Some(at) = dashboard.find("id=\"test-check-telegram\"") else {
        return;
    };
    let Some(start) = dashboard[..at].rfind("<input") else {
        return;
    };
    let Some(end) = dashboard[at..].find('>').map(|relative| at + relative) else {
        return;
    };
    if dashboard[start..end]
        .split_whitespace()
        .any(|token| token.starts_with("checked"))
    {
        return;
    }
    dashboard.insert_str(end, " checked");
}

/// Overlay on a static, already ordered test-dashboard fixture. This is not
/// an HTTP handler or a port of the legacy matrix/history/browser controls.
/// Dashboard markup has to be a trusted compiled fixture, never request text.
pub(super) fn admin_tests_fixture_html(
    view: AdminTestsView<'_>,
    trusted_dashboard: &str,
) -> String {
    let (health, states) = ordered(view);
    let mut output = trusted_dashboard.to_owned();
    for (endpoint, state) in states.iter().filter(|(endpoint, _)| endpoint.enabled) {
        let escaped_id = html_text(endpoint.id);
        let (detail, time) = note(health.get(endpoint.id).copied(), view.now_ms);
        let (detail, time) = (html_text(&detail), html_text(&time));
        let input = format!("id=\"test-tile-{escaped_id}\"><input type=\"checkbox\" id=\"test-endpoint-{escaped_id}\"");
        let class = state.class();
        output = output.replacen(
            &format!("class=\"test-target-option\" {input}"),
            &format!("class=\"test-target-option test-tile-{class}\" {input}"),
            1,
        );
        let end = format!("<small>{escaped_id}</small>");
        let badge = state.badge();
        output = output.replacen(
            &format!("{end}</span></label>"),
            &format!("{end}<span class=\"test-tile-state\">{badge}</span><span class=\"test-tile-detail\">{detail}</span><span class=\"test-tile-time\">{time}</span></span></label>"),
            1,
        );
    }
    ensure_telegram_checked(&mut output);
    let bar = status_bar(view, &states);
    if let Some(at) = output.find("<section class=\"card test-card\" id=\"test-endpoints\">") {
        output.insert_str(at, &bar);
    }
    if !output.contains("id=\"test-status-bar\"") {
        let anchor = "<div class=\"test-dashboard\" id=\"test-workspace\">";
        if let Some(at) = output.find(anchor) {
            output.insert_str(at + anchor.len(), &bar);
        }
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn story(
        authorized: impl FnOnce() -> bool,
        prepare_and_render: impl FnOnce() -> String,
    ) -> Option<String> {
        authorized().then(prepare_and_render)
    }

    #[test]
    fn exact_existing_admin_tests_overlay_on_the_legacy_dashboard_fixture() {
        let fixtures: Value = serde_json::from_str(include_str!(
            "../tests/admin-tests-presentation-contract.json"
        ))
        .unwrap();
        let dictionary = fixtures["lines"].as_array().unwrap();
        let decode = |packed: &Value| {
            packed
                .as_array()
                .unwrap()
                .iter()
                .map(|id| dictionary[id.as_u64().unwrap() as usize].as_str().unwrap())
                .collect::<Vec<_>>()
                .concat()
        };
        for case in fixtures["cases"].as_array().unwrap() {
            let input = &case["input"];
            let endpoints: Vec<_> = input["endpoints"]
                .as_array()
                .unwrap()
                .iter()
                .map(|ep| AdminTestEndpoint {
                    id: ep["id"].as_str().unwrap(),
                    enabled: ep["enabled"].as_bool().unwrap(),
                })
                .collect();
            let health_input = input["health"].as_array().unwrap();
            let labels: Vec<Vec<&str>> = health_input
                .iter()
                .map(|h| {
                    h["failed_labels"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|v| v.as_str().unwrap())
                        .collect()
                })
                .collect();
            let health: Vec<_> = health_input
                .iter()
                .zip(&labels)
                .map(|(h, labels)| AdminTestHealth {
                    endpoint_id: h["endpoint_id"].as_str().unwrap(),
                    passed: h["pass_count"].as_u64().unwrap().try_into().unwrap(),
                    failed: h["fail_count"].as_u64().unwrap().try_into().unwrap(),
                    checked_at_ms: h["checked_at_ms"].as_i64(),
                    failed_labels: labels,
                })
                .collect();
            let view = AdminTestsView {
                endpoints: &endpoints,
                health: &health,
                now_ms: input["now_ms"].as_i64().unwrap(),
            };
            assert_eq!(
                admin_test_endpoint_order(view)
                    .into_iter()
                    .map(|ep| ep.id)
                    .collect::<Vec<_>>(),
                case["order"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|id| id.as_str().unwrap())
                    .collect::<Vec<_>>()
            );
            let output = story(
                || true,
                || admin_tests_fixture_html(view, &decode(&case["prepared"])),
            )
            .unwrap();
            assert!(output.contains(&admin_tests_status_html(view)));
            assert_eq!(output, decode(&case["expected"]));
        }
    }

    #[test]
    fn denied_story_never_prepares_or_renders_dashboard() {
        let denied = story(|| false, || panic!("denied fixtures do not prepare data"));
        assert!(denied.is_none());
    }
}

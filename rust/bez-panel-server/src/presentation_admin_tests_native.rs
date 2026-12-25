use super::admin_tests::{admin_test_endpoint_order, admin_tests_status_html, AdminTestsView};
use super::admin_tests_chrome::admin_layout;
use crate::presentation_shell::{html_text, page};
use std::collections::{BTreeMap, BTreeSet};

const FRAME: &str = include_str!("presentation_assets/admin-tests-native-frame.html");
const SUMMARY: &str = include_str!("presentation_assets/admin-tests-native-summary.html");
const MATRIX: &str = include_str!("presentation_assets/admin-tests-native-matrix.html");
const ROW: &str = include_str!("presentation_assets/admin-tests-native-row.html");
const EMPTY: &str = "<div class=\"test-empty\">There are no endpoints in the catalog yet.</div>";

#[derive(Clone, Copy)]
pub enum AdminTestPurpose {
    UserRelay,
    DiagnosticFallback,
}

#[derive(Clone, Copy)]
pub struct AdminTestMatrixDetails<'a> {
    pub endpoint_id: &'a str,
    pub label: &'a str,
    pub kind: &'a str,
    pub purpose: AdminTestPurpose,
    pub latency_ms: Option<f64>,
    pub speed_mbps: Option<f64>,
    pub site_passes: &'a [bool],
    /// Date formatted by the trusted data adapter with its server locale.
    pub checked_at_display: Option<&'a str>,
}

/// Authorized read-only SSR inputs. No request-derived action, command,
/// history runner, probe result loader, or credentials can be supplied.
#[derive(Clone, Copy)]
pub struct AdminTestsDashboardView<'a> {
    pub tests: AdminTestsView<'a>,
    pub matrix: &'a [AdminTestMatrixDetails<'a>],
    /// Legacy absolute display for the most recent check; no new timezone
    /// assumption or format is made in this presentation layer.
    pub latest_check_display: Option<&'a str>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InvalidAdminTestsDashboard;

fn fill(template: &str, values: &[(&str, &str)]) -> String {
    let (mut output, tail) = values.iter().fold(
        (String::new(), template),
        |(mut html, rest), &(key, value)| {
            let (before, after) = rest
                .split_once(key)
                .expect("static read-only dashboard marker");
            html.push_str(before);
            html.push_str(value);
            (html, after)
        },
    );
    output.push_str(tail);
    output
}

fn elapsed(now: i64, past: Option<i64>) -> String {
    let Some(past) = past else {
        return "Not checked".into();
    };
    let minutes = now.saturating_sub(past).div_euclid(60_000).max(0);
    if minutes < 1 {
        return "just now".into();
    }
    if minutes < 60 {
        return format!("{minutes} min ago");
    }
    let hours = minutes / 60;
    if hours < 24 {
        return format!("{hours} h ago");
    }
    format!("{} d ago", hours / 24)
}

fn flag(id: &str) -> &'static str {
    if id.starts_with("de-") || id.contains("-de-") {
        "🇩🇪"
    } else if id.starts_with("us-") || id.contains("-us-") {
        "🇺🇸"
    } else if id.starts_with("ru-") {
        "🇷🇺"
    } else {
        ""
    }
}

fn measured(value: Option<f64>, unit: &str) -> String {
    value.filter(|v| v.is_finite()).map_or_else(
        || "—".into(),
        |v| {
            if v == 0.0 {
                format!("0 {unit}")
            } else {
                format!("{v} {unit}")
            }
        },
    )
}

/// Render the full inert dashboard shell for retained admin test sections.
/// Frontend run actions, row activations, filters, score list, actual run
/// records and polling remain with the legacy UI and are not mounted here.
pub(super) fn dashboard_sections(
    input: AdminTestsDashboardView<'_>,
    row_template: &str,
    speed_text: Option<&BTreeMap<&str, &str>>,
) -> Result<(String, String), InvalidAdminTestsDashboard> {
    let details: BTreeMap<_, _> = input
        .matrix
        .iter()
        .map(|row| (row.endpoint_id, row))
        .collect();
    let order = admin_test_endpoint_order(input.tests);
    if details.len() != input.matrix.len()
        || order.len() != details.len()
        || order.iter().map(|ep| ep.id).collect::<BTreeSet<_>>().len() != order.len()
        || order.iter().any(|ep| !details.contains_key(ep.id))
    {
        return Err(InvalidAdminTestsDashboard);
    }
    let health: BTreeMap<_, _> = input
        .tests
        .health
        .iter()
        .map(|h| (h.endpoint_id, h))
        .collect();
    let works = |id| {
        health
            .get(id)
            .is_some_and(|h| h.passed > 0 && h.passed >= h.failed)
    };
    let working = order.iter().filter(|ep| works(ep.id)).count();
    let attention = order.len() - working;
    let latest = input
        .tests
        .health
        .iter()
        .filter_map(|h| h.checked_at_ms)
        .max();
    let summary = fill(
        SUMMARY,
        &[
            ("__BEZ_NATIVE_TOTAL__", &order.len().to_string()),
            ("__BEZ_NATIVE_WORKING__", &working.to_string()),
            (
                "__BEZ_NATIVE_ATTENTION_CLASS__",
                if attention > 0 {
                    "warning-text"
                } else {
                    "success-text"
                },
            ),
            ("__BEZ_NATIVE_ATTENTION__", &attention.to_string()),
            (
                "__BEZ_NATIVE_LATEST__",
                &html_text(latest.and(input.latest_check_display).unwrap_or("No data")),
            ),
            (
                "__BEZ_NATIVE_LATEST_RELATIVE__",
                &elapsed(input.tests.now_ms, latest),
            ),
        ],
    );
    let rows = order
        .iter()
        .map(|ep| {
            let more = details[ep.id];
            let h = health.get(ep.id);
            let (state, state_text) = if works(ep.id) {
                ("ok", "Works")
            } else if h.is_some() {
                ("error", "Error")
            } else {
                ("unknown", "Not checked")
            };
            let site_summary = if h.is_none() || more.site_passes.is_empty() {
                "No site data".into()
            } else {
                format!(
                    "{} of {} sites",
                    more.site_passes.iter().filter(|passed| **passed).count(),
                    more.site_passes.len()
                )
            };
            let counts = h.map_or_else(
                || "Run a health check".into(),
                |h| format!("{} passed · {} failed", h.passed, h.failed),
            );
            let id = html_text(ep.id);
            let relative = elapsed(input.tests.now_ms, h.and_then(|h| h.checked_at_ms));
            fill(
                row_template,
                &[
                    ("__BEZ_NATIVE_ENDPOINT_ID__", &id),
                    ("__BEZ_NATIVE_ENDPOINT_FLAG__", flag(ep.id)),
                    ("__BEZ_NATIVE_ENDPOINT_LABEL__", &html_text(more.label)),
                    ("__BEZ_NATIVE_ENDPOINT_ID__", &id),
                    (
                        "__BEZ_NATIVE_PURPOSE__",
                        match more.purpose {
                            AdminTestPurpose::UserRelay => "User relay",
                            AdminTestPurpose::DiagnosticFallback => "Diagnostic fallback",
                        },
                    ),
                    ("__BEZ_NATIVE_KIND__", &html_text(more.kind)),
                    (
                        "__BEZ_NATIVE_ENABLED__",
                        if ep.enabled { "Enabled" } else { "Disabled" },
                    ),
                    ("__BEZ_NATIVE_STATE__", state),
                    ("__BEZ_NATIVE_STATE_LABEL__", state_text),
                    (
                        "__BEZ_NATIVE_LATENCY__",
                        &measured(h.and(more.latency_ms), "ms"),
                    ),
                    (
                        "__BEZ_NATIVE_SPEED__",
                        &h.and_then(|_| speed_text.and_then(|rows| rows.get(ep.id)))
                            .map(|value| format!("{} Mbps", html_text(value)))
                            .unwrap_or_else(|| measured(h.and(more.speed_mbps), "Mbps")),
                    ),
                    ("__BEZ_NATIVE_SITES__", &site_summary),
                    ("__BEZ_NATIVE_SITE_COUNTS__", &counts),
                    ("__BEZ_NATIVE_CHECKED_RELATIVE__", &relative),
                    (
                        "__BEZ_NATIVE_CHECKED_ABSOLUTE__",
                        &html_text(
                            h.and_then(|h| h.checked_at_ms)
                                .and(more.checked_at_display)
                                .unwrap_or("No data"),
                        ),
                    ),
                ],
            )
        })
        .collect::<Vec<_>>()
        .concat();
    let matrix = if rows.is_empty() {
        EMPTY.to_owned()
    } else {
        fill(MATRIX, &[("__BEZ_NATIVE_ROWS__", &rows)])
    };
    Ok((summary, matrix))
}

pub fn admin_tests_readonly_html(
    input: AdminTestsDashboardView<'_>,
) -> Result<String, InvalidAdminTestsDashboard> {
    let (summary, matrix) = dashboard_sections(input, ROW, None)?;
    let status = admin_tests_status_html(input.tests);
    let dashboard = fill(
        FRAME,
        &[
            ("__BEZ_NATIVE_STATUS__", &status),
            ("__BEZ_NATIVE_SUMMARY__", &summary),
            ("__BEZ_NATIVE_MATRIX__", &matrix),
        ],
    );
    let layout = admin_layout("/admin/tests", &dashboard).replacen(
        "<main class=\"main-content \">",
        "<main class=\"main-content test-dashboard-main\">",
        1,
    );
    Ok(page("VPN Test Center", &layout))
}

#[cfg(test)]
mod tests {
    use super::super::admin_tests::{AdminTestEndpoint, AdminTestHealth};
    use super::*;
    use serde_json::Value;

    #[test]
    fn exact_existing_read_only_sections_keep_original_order_and_bytes() {
        let fixtures: Value =
            serde_json::from_str(include_str!("../tests/admin-tests-native-contract.json"))
                .unwrap();
        let dictionary = fixtures["lines"].as_array().unwrap();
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
                        .map(|l| l.as_str().unwrap())
                        .collect()
                })
                .collect();
            let health: Vec<_> = health_input
                .iter()
                .zip(&labels)
                .map(|(h, labels)| AdminTestHealth {
                    endpoint_id: h["endpoint_id"].as_str().unwrap(),
                    passed: h["pass_count"].as_u64().unwrap() as u32,
                    failed: h["fail_count"].as_u64().unwrap() as u32,
                    checked_at_ms: h["checked_at_ms"].as_i64(),
                    failed_labels: labels,
                })
                .collect();
            let detail_rows = case["matrix"].as_array().unwrap();
            let site_sets: Vec<Vec<bool>> = detail_rows
                .iter()
                .map(|row| {
                    row["sites"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|v| v.as_bool().unwrap())
                        .collect()
                })
                .collect();
            let matrix: Vec<_> = detail_rows
                .iter()
                .zip(&site_sets)
                .map(|(row, sites)| AdminTestMatrixDetails {
                    endpoint_id: row["id"].as_str().unwrap(),
                    label: row["label"].as_str().unwrap(),
                    kind: row["kind"].as_str().unwrap(),
                    purpose: if row["user_facing"].as_bool().unwrap() {
                        AdminTestPurpose::UserRelay
                    } else {
                        AdminTestPurpose::DiagnosticFallback
                    },
                    latency_ms: row["latency_ms"].as_f64(),
                    speed_mbps: row["speed_mbps"].as_f64(),
                    site_passes: sites,
                    checked_at_display: row["checked_at_display"].as_str(),
                })
                .collect();
            let view = AdminTestsDashboardView {
                tests: AdminTestsView {
                    endpoints: &endpoints,
                    health: &health,
                    now_ms: input["now_ms"].as_i64().unwrap(),
                },
                matrix: &matrix,
                latest_check_display: case["latest_check_display"].as_str(),
            };
            let output = admin_tests_readonly_html(view).unwrap();
            let expected = case["expected"]
                .as_array()
                .unwrap()
                .iter()
                .map(|id| dictionary[id.as_u64().unwrap() as usize].as_str().unwrap())
                .collect::<Vec<_>>()
                .concat();
            assert_eq!(output, expected);
            for prohibited in [
                "runQuickTest()",
                "runBenchmark()",
                "loadVpnTestHistory()",
                "runProbe()",
                "openEndpointDetail(",
            ] {
                assert!(!output.contains(prohibited), "{prohibited}");
            }
            let section_order = [
                "class=\"test-hero\"",
                "id=\"test-status-bar\"",
                "aria-label=\"Testing summary\"",
                "id=\"current-endpoints\"",
                "id=\"recent-tests\"",
            ];
            assert!(section_order
                .windows(2)
                .all(|pair| output.find(pair[0]).unwrap() < output.find(pair[1]).unwrap()));
        }
    }

    #[test]
    fn incomplete_matrix_does_not_render_partial_admin_state() {
        let endpoint = AdminTestEndpoint {
            id: "fixture-missing-row",
            enabled: true,
        };
        let input = AdminTestsDashboardView {
            tests: AdminTestsView {
                endpoints: &[endpoint],
                health: &[],
                now_ms: 0,
            },
            matrix: &[],
            latest_check_display: None,
        };
        assert_eq!(
            admin_tests_readonly_html(input),
            Err(InvalidAdminTestsDashboard)
        );
    }
}

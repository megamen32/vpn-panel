use bez_panel_server::{
    admin_test_plan::project_plan,
    presentation::{
        admin_tests_active_html, AdminTestEndpoint, AdminTestHealth, AdminTestMatrixDetails,
        AdminTestPurpose, AdminTestScore, AdminTestsDashboardView, AdminTestsView,
    },
};
use serde_json::Value;
#[test]
fn exact_active_dashboard_bytes_match_legacy_node() {
    let fixtures: Value =
        serde_json::from_str(include_str!("admin-tests-active-contract.json")).unwrap();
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
        let plan = project_plan(&case["plan"]).unwrap();
        let scores: Vec<_> = case["scores"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| AdminTestScore {
                endpoint_id: s["endpointId"].as_str().unwrap(),
                score: s["score"].as_f64(),
                passed: s["passed"].as_i64().unwrap() as i32,
                effective_observations: s["effectiveObservations"].as_i64().unwrap() as i32,
                endpoint_failures: s["endpointFailures"].as_i64().unwrap() as i32,
                runner_errors: s["runnerErrors"].as_i64().unwrap() as i32,
                telegram_median_ms: s["telegramMedianMs"].as_i64().map(|n| n as i32),
            })
            .collect();
        let output = admin_tests_active_html(view, &plan, &scores).unwrap();
        let expected = case["expected"]
            .as_array()
            .unwrap()
            .iter()
            .map(|id| dictionary[id.as_u64().unwrap() as usize].as_str().unwrap())
            .collect::<Vec<_>>()
            .concat();
        if output != expected {
            let at = output
                .bytes()
                .zip(expected.bytes())
                .position(|(a, b)| a != b)
                .unwrap_or(output.len().min(expected.len()));
            panic!(
                "HTML differs at byte {at}; actual {:?}; expected {:?}",
                String::from_utf8_lossy(
                    &output.as_bytes()[at.saturating_sub(80)..(at + 150).min(output.len())]
                ),
                String::from_utf8_lossy(
                    &expected.as_bytes()[at.saturating_sub(80)..(at + 150).min(expected.len())]
                )
            );
        }
    }
}

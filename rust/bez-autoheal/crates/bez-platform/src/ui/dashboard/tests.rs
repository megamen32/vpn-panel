use super::*;

fn run(network_key: Option<&str>, results: Vec<DiagnosticsSampleInput>) -> DiagnosticsRunInput {
    DiagnosticsRunInput {
        network: network_key.map(|key| DiagnosticsNetworkInput {
            key: Some(key.to_owned()),
        }),
        finished_at: Some("2026-12-05T10:00:00Z".to_owned()),
        results,
        ..DiagnosticsRunInput::default()
    }
}

fn sample(
    endpoint: &str,
    reachable: Option<bool>,
    checked_at: Option<&str>,
    latency_ms: Option<f64>,
    speed_mbps: Option<f64>,
    speed_checked_at: Option<&str>,
) -> DiagnosticsSampleInput {
    DiagnosticsSampleInput {
        endpoint: Some(endpoint.to_owned()),
        reachable,
        checked_at: checked_at.map(str::to_owned),
        latency_ms,
        speed_mbps,
        speed_checked_at: speed_checked_at.map(str::to_owned),
        ..DiagnosticsSampleInput::default()
    }
}

#[test]
fn endpoint_measurements_preserves_fallback_and_latest_speed() {
    let request = DiagnosticsMeasurementsRequest {
        runs: vec![run(
            Some("wifi-red"),
            vec![
                sample(
                    "de-http",
                    Some(false),
                    Some("2026-12-05T09:00:00Z"),
                    Some(10.0),
                    Some(5.0),
                    Some("2026-12-05T09:01:00Z"),
                ),
                DiagnosticsSampleInput {
                    error: Some("timeout".to_owned()),
                    ..sample(
                        "de-http",
                        Some(false),
                        Some("2026-12-05T09:02:00Z"),
                        Some(14.0),
                        Some(7.0),
                        Some("2026-12-05T09:03:00Z"),
                    )
                },
            ],
        )],
    };
    let output = endpoint_measurements(&request, Some("wifi-red"));
    let measurement = output.get("de-http").expect("endpoint result");
    assert_eq!(measurement.reachable, Some(false));
    assert_eq!(
        measurement.checked_at.as_deref(),
        Some("2026-12-05T09:02:00Z")
    );
    assert_eq!(measurement.error.as_deref(), Some("timeout"));
    assert_eq!(measurement.latency_ms, Some(12));
    assert_eq!(measurement.speed_mbps, Some(7.0));
    assert_eq!(
        measurement.speed_checked_at.as_deref(),
        Some("2026-12-05T09:03:00Z")
    );
}

#[test]
fn endpoint_measurements_filters_network_and_failed_runs() {
    let mut failed = run(
        Some("wifi-red"),
        vec![sample("failed", Some(true), None, None, None, None)],
    );
    failed.error = Some("interrupted".to_owned());
    let request = DiagnosticsMeasurementsRequest {
        runs: vec![
            run(
                Some("wifi-blue"),
                vec![sample("blue", Some(true), None, None, None, None)],
            ),
            run(
                None,
                vec![sample("unknown", Some(true), None, None, None, None)],
            ),
            failed,
        ],
    };
    let output = endpoint_measurements(&request, Some("wifi-red"));
    assert!(output.is_empty());
    let output = endpoint_measurements(&request, None);
    assert!(output.contains_key("blue"));
    assert!(output.contains_key("unknown"));
    assert!(!output.contains_key("failed"));
}

#[test]
fn endpoint_measurements_matches_legacy_first_reachability_and_speed_fallback() {
    let first = DiagnosticsRunInput {
        finished_at: Some("2026-12-05T10:00:00Z".to_owned()),
        results: vec![DiagnosticsSampleInput {
            ok: Some(false),
            ..sample("de-http", None, None, Some(20.0), Some(4.0), None)
        }],
        ..run(
            Some("wifi-red"),
            vec![DiagnosticsSampleInput {
                ok: Some(false),
                ..DiagnosticsSampleInput::default()
            }],
        )
    };
    let second = run(
        Some("wifi-red"),
        vec![sample(
            "de-http",
            Some(true),
            Some("2026-12-05T11:00:00Z"),
            Some(8.0),
            Some(9.0),
            Some("2026-12-05T11:01:00Z"),
        )],
    );
    let output = endpoint_measurements(
        &DiagnosticsMeasurementsRequest {
            runs: vec![first, second],
        },
        None,
    );
    let measurement = output.get("de-http").expect("endpoint result");
    assert_eq!(measurement.reachable, Some(false));
    assert_eq!(
        measurement.checked_at.as_deref(),
        Some("2026-12-05T10:00:00Z")
    );
    assert_eq!(measurement.latency_ms, Some(20));
    assert_eq!(measurement.speed_mbps, Some(9.0));
    assert_eq!(
        measurement.speed_checked_at.as_deref(),
        Some("2026-12-05T11:01:00Z")
    );
    assert_eq!(measurement.error.as_deref(), Some("Ошибка проверки"));
}

#[test]
fn endpoint_measurements_serializes_legacy_field_names() {
    let output = endpoint_measurements(
        &DiagnosticsMeasurementsRequest {
            runs: vec![run(
                Some("wifi-red"),
                vec![sample(
                    "de-http",
                    Some(true),
                    Some("2026-12-05T10:00:00Z"),
                    Some(12.0),
                    Some(6.5),
                    Some("2026-12-05T10:01:00Z"),
                )],
            )],
        },
        None,
    );
    let value = serde_json::to_value(output).expect("measurement JSON");
    assert_eq!(
        value["de-http"]
            .as_object()
            .expect("measurement object")
            .keys()
            .cloned()
            .collect::<Vec<_>>(),
        vec![
            "checkedAt",
            "error",
            "latencyMs",
            "reachable",
            "speedCheckedAt",
            "speedMbps",
        ]
    );
}

//! Pure view models for the BezVPN macOS dashboard.
//!
//! The old dashboard mixed data preparation with DOM rendering and HTTP
//! requests.  This module keeps the data contract while returning typed,
//! render-neutral values.  It deliberately has no clock, process, network, or
//! filesystem dependency.

use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::BTreeMap;

pub type EndpointId = String;
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct DiagnosticsMeasurementsRequest {
    #[serde(default)]
    pub runs: Vec<DiagnosticsRunInput>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct DiagnosticsRunInput {
    #[serde(default)]
    pub error: Option<String>,
    #[serde(rename = "networkChanged", default)]
    pub network_changed: bool,
    #[serde(default)]
    pub network: Option<DiagnosticsNetworkInput>,
    #[serde(rename = "finishedAt", default)]
    pub finished_at: Option<String>,
    #[serde(default)]
    pub results: Vec<DiagnosticsSampleInput>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct DiagnosticsNetworkInput {
    #[serde(default)]
    pub key: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct DiagnosticsSampleInput {
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default)]
    pub reachable: Option<bool>,
    #[serde(default)]
    pub ok: Option<bool>,
    #[serde(rename = "checkedAt", default)]
    pub checked_at: Option<String>,
    #[serde(rename = "speedCheckedAt", default)]
    pub speed_checked_at: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(rename = "latencyMs", default)]
    pub latency_ms: Option<f64>,
    #[serde(rename = "speedMbps", default)]
    pub speed_mbps: Option<f64>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct DiagnosticsMeasurementView {
    pub reachable: Option<bool>,
    #[serde(rename = "checkedAt")]
    pub checked_at: Option<String>,
    pub error: Option<String>,
    #[serde(rename = "latencyMs")]
    pub latency_ms: Option<i64>,
    #[serde(rename = "speedMbps")]
    pub speed_mbps: Option<f64>,
    #[serde(rename = "speedCheckedAt")]
    pub speed_checked_at: Option<String>,
}

fn diagnostics_network_key(run: &DiagnosticsRunInput) -> &str {
    if run.network_changed {
        return "unknown";
    }
    match run
        .network
        .as_ref()
        .and_then(|network| network.key.as_deref())
    {
        Some(key) if key != "unknown" => key,
        _ => "unknown",
    }
}

fn diagnostics_run_failed(run: &DiagnosticsRunInput) -> bool {
    run.error.as_deref().is_some_and(|error| !error.is_empty())
}

fn median_latency(values: &mut [f64]) -> Option<i64> {
    if values.is_empty() {
        return None;
    }
    values.sort_by(|left, right| left.partial_cmp(right).unwrap_or(Ordering::Equal));
    let middle = values.len() / 2;
    let median = if values.len() % 2 == 1 {
        values[middle]
    } else {
        (values[middle - 1] + values[middle]) / 2.0
    };
    Some(median.round() as i64)
}

/// Reproduce the legacy `endpoint_measurements` fallback used by web-ui.py.
pub fn endpoint_measurements(
    request: &DiagnosticsMeasurementsRequest,
    network_key: Option<&str>,
) -> BTreeMap<EndpointId, DiagnosticsMeasurementView> {
    let mut measurements = BTreeMap::new();
    for run in &request.runs {
        let run_network = diagnostics_network_key(run);
        if diagnostics_run_failed(run)
            || network_key.is_some_and(|key| key == "unknown" || run_network != key)
        {
            continue;
        }
        let mut by_endpoint: BTreeMap<&str, Vec<&DiagnosticsSampleInput>> = BTreeMap::new();
        for sample in &run.results {
            if let Some(endpoint) = sample.endpoint.as_deref().filter(|value| !value.is_empty()) {
                by_endpoint.entry(endpoint).or_default().push(sample);
            }
        }
        for (endpoint, samples) in by_endpoint {
            let measurement = measurements
                .entry(endpoint.to_owned())
                .or_insert_with(DiagnosticsMeasurementView::default);
            if measurement.reachable.is_none() {
                let states: Vec<bool> = samples
                    .iter()
                    .filter_map(|sample| sample.reachable.or(sample.ok))
                    .collect();
                if !states.is_empty() {
                    measurement.reachable = Some(states.iter().any(|state| *state));
                    measurement.checked_at = samples
                        .iter()
                        .filter_map(|sample| {
                            sample.checked_at.as_deref().or(run.finished_at.as_deref())
                        })
                        .max()
                        .map(str::to_owned);
                    if measurement.reachable == Some(false) {
                        measurement.error = samples
                            .iter()
                            .find_map(|sample| {
                                sample.error.as_deref().filter(|error| !error.is_empty())
                            })
                            .map(str::to_owned)
                            .or_else(|| Some("Ошибка проверки".to_owned()));
                    }
                    let mut latencies: Vec<f64> = samples
                        .iter()
                        .filter_map(|sample| sample.latency_ms)
                        .collect();
                    measurement.latency_ms = median_latency(&mut latencies);
                }
            }
            for sample in samples {
                if sample.speed_mbps.is_some_and(|speed| speed > 0.0) {
                    let checked_at = sample
                        .speed_checked_at
                        .as_deref()
                        .or(sample.checked_at.as_deref())
                        .or(run.finished_at.as_deref());
                    if checked_at.is_some_and(|stamp| {
                        measurement
                            .speed_checked_at
                            .as_deref()
                            .is_none_or(|current| stamp > current)
                    }) {
                        measurement.speed_mbps = sample.speed_mbps;
                        measurement.speed_checked_at = checked_at.map(str::to_owned);
                    }
                }
            }
        }
    }
    measurements
}

#[cfg(test)]
mod tests;

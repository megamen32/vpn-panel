//! Pure projection for the public server's endpoint quality report.
const FAST_MS: f64 = 250.0;
const UNUSABLE_MS: f64 = 2_000.0;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct EndpointScoreRow<'a> {
    pub endpoint_id: &'a str,
    pub reliability: Option<f64>,
    pub passed: i32,
    pub effective_observations: i32,
    pub endpoint_failures: i32,
    pub runner_errors: i32,
    pub telegram_median_ms: Option<f64>,
    pub telegram_p95_ms: Option<f64>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct EndpointScore<'a> {
    pub endpoint_id: &'a str,
    pub score: Option<f64>,
    pub passed: i32,
    pub effective_observations: i32,
    pub endpoint_failures: i32,
    pub runner_errors: i32,
    pub telegram_median_ms: Option<f64>,
    pub telegram_p95_ms: Option<f64>,
}

/// Compatibility with the server projection's Math.round, including negative
/// ties. The HTTP adapter owns conversion from PostgreSQL numeric columns.
fn round_js(value: f64) -> f64 {
    let lower = value.floor();
    let rounded = if value - lower < 0.5 {
        lower
    } else {
        lower + 1.0
    };
    if rounded == 0.0 && value.is_sign_negative() {
        -0.0
    } else {
        rounded
    }
}

/// Keep missing reliability distinct from a measured zero. Missing latency
/// leaves the original SQL reliability value untouched.
pub fn endpoint_score(reliability: Option<f64>, median_ms: Option<f64>) -> Option<f64> {
    let reliability = reliability?;
    if let Some(median_ms) = median_ms {
        let normalized = ((UNUSABLE_MS - median_ms) / (UNUSABLE_MS - FAST_MS)).clamp(0.0, 1.0);
        Some(round_js(reliability * (0.35 + 0.65 * normalized.sqrt()) * 10.0) / 10.0)
    } else {
        Some(reliability)
    }
}

/// Preserve database ordering; the row-level projected score is not a new
/// sorting or route-selection policy.
pub fn project_endpoint_scores<'a>(rows: &[EndpointScoreRow<'a>]) -> Vec<EndpointScore<'a>> {
    rows.iter()
        .map(|row| EndpointScore {
            endpoint_id: row.endpoint_id,
            score: endpoint_score(row.reliability, row.telegram_median_ms),
            passed: row.passed,
            effective_observations: row.effective_observations,
            endpoint_failures: row.endpoint_failures,
            runner_errors: row.runner_errors,
            telegram_median_ms: row.telegram_median_ms,
            telegram_p95_ms: row.telegram_p95_ms,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn number(value: &str) -> Option<f64> {
        (value != "-").then(|| value.parse().unwrap())
    }

    #[test]
    fn shared_fastify_projection_cases_preserve_rows_and_wire_nulls() {
        let fixtures = include_str!("../../../fixtures/server-endpoint-scores.tsv");
        let (input, expected): (Vec<_>, Vec<_>) = fixtures
            .lines()
            .skip(1)
            .map(|line| {
                let v: Vec<_> = line.split('\t').collect();
                assert_eq!(v.len(), 9);
                let row = EndpointScoreRow {
                    endpoint_id: v[0],
                    reliability: number(v[1]),
                    passed: v[2].parse().unwrap(),
                    effective_observations: v[3].parse().unwrap(),
                    endpoint_failures: v[4].parse().unwrap(),
                    runner_errors: v[5].parse().unwrap(),
                    telegram_median_ms: number(v[6]),
                    telegram_p95_ms: number(v[7]),
                };
                (
                    row,
                    EndpointScore {
                        endpoint_id: row.endpoint_id,
                        score: number(v[8]),
                        passed: row.passed,
                        effective_observations: row.effective_observations,
                        endpoint_failures: row.endpoint_failures,
                        runner_errors: row.runner_errors,
                        telegram_median_ms: row.telegram_median_ms,
                        telegram_p95_ms: row.telegram_p95_ms,
                    },
                )
            })
            .unzip();
        assert_eq!(project_endpoint_scores(&input), expected);
        assert!(project_endpoint_scores(&[]).is_empty());
    }

    #[test]
    fn nonfinite_values_match_raw_typescript_before_json_serialization() {
        assert_eq!(endpoint_score(None, Some(f64::NAN)), None);
        assert!(endpoint_score(Some(f64::NAN), None).unwrap().is_nan());
        assert!(endpoint_score(Some(90.0), Some(f64::NAN)).unwrap().is_nan());
        assert_eq!(
            endpoint_score(Some(f64::INFINITY), None),
            Some(f64::INFINITY)
        );
        assert_eq!(endpoint_score(Some(90.0), Some(f64::INFINITY)), Some(31.5));
        assert_eq!(
            endpoint_score(Some(90.0), Some(f64::NEG_INFINITY)),
            Some(90.0)
        );
    }

    #[test]
    fn math_round_is_not_rust_round_for_negative_ties() {
        assert_eq!(round_js(-1.5), -1.0);
        assert_eq!(round_js(1.5), 2.0);
        assert!(round_js(-0.5).is_sign_negative());
    }
}

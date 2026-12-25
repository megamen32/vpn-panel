//! Pure endpoint availability/latency scoring shared by both server paths.
const FAST_MS: f64 = 250.0;
const UNUSABLE_MS: f64 = 2_000.0;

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

fn decode(value: String) -> Result<f64, std::num::ParseFloatError> {
    match value.as_str() {
        "NaN" => Ok(f64::NAN),
        "Infinity" => Ok(f64::INFINITY),
        "-Infinity" => Ok(f64::NEG_INFINITY),
        _ => value.parse(),
    }
}

fn encode(value: f64) -> String {
    if value == f64::INFINITY {
        "Infinity".to_owned()
    } else if value == f64::NEG_INFINITY {
        "-Infinity".to_owned()
    } else {
        value.to_string()
    }
}

/// Keep null, signed zero, and non-finite numbers distinct across JSON.
pub fn render_scores(input: &[u8]) -> Result<String, Box<dyn std::error::Error>> {
    let rows: Vec<(Option<String>, Option<String>)> = serde_json::from_slice(input)?;
    let projected = rows
        .into_iter()
        .map(|(reliability, median)| {
            Ok(endpoint_score(
                reliability.map(decode).transpose()?,
                median.map(decode).transpose()?,
            )
            .map(encode))
        })
        .collect::<Result<Vec<_>, std::num::ParseFloatError>>()?;
    Ok(serde_json::to_string(&projected)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn wire_scores_preserve_nulls_negative_zero_and_non_finite() {
        let wire = br#"[[null,"NaN"],["-0",null],["NaN",null],["Infinity",null],["90","Infinity"],["90","-Infinity"],["100","250"]]"#;
        let scores: serde_json::Value =
            serde_json::from_str(&render_scores(wire).unwrap()).unwrap();
        assert_eq!(
            scores,
            json!([null, "-0", "NaN", "Infinity", "31.5", "90", "100"])
        );
    }

    #[test]
    fn math_round_is_not_rust_round_for_negative_ties() {
        assert_eq!(round_js(-1.5), -1.0);
        assert_eq!(round_js(1.5), 2.0);
        assert!(round_js(-0.5).is_sign_negative());
    }
}

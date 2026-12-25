//! Pure Happ JSON quality overlay. No endpoint selection or routing policy.
#[cfg(feature = "subscription-pg-sqlx")]
#[path = "subscription_happ_quality_sqlx.rs"]
pub mod sqlx;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Target {
    Mac,
    Android,
    Lan,
}

impl Target {
    fn label(self) -> &'static str {
        match self {
            Self::Mac => "Mac",
            Self::Android => "Android",
            Self::Lan => "LAN",
        }
    }
}

pub struct Stage<'a> {
    pub id: &'a str,
    pub median_ms: Option<f64>,
    pub median_mbps: Option<f64>,
}

pub struct Measurement<'a> {
    pub effective_observations: u32,
    pub passed: u32,
    pub stages: &'a [Stage<'a>],
}

pub struct MatrixRow<'a> {
    pub target: Target,
    pub client: &'a str,
    pub measurement: Measurement<'a>,
}

pub struct Detail<'a> {
    pub endpoint_id: &'a str,
    pub summary: Option<Measurement<'a>>,
    pub matrix: &'a [MatrixRow<'a>],
}

#[derive(Debug, PartialEq)]
pub struct Quality<'a> {
    pub endpoint_id: &'a str,
    pub observations: u32,
    pub reliability: Option<f64>,
    pub latency_ms: Option<f64>,
    pub mbps: Option<f64>,
    pub source: &'static str,
}

pub fn quality_overlay<'a>(details: &[Detail<'a>], target: Option<Target>) -> Vec<Quality<'a>> {
    details
        .iter()
        .map(|detail| {
            let measurement = match target {
                None => detail.summary.as_ref(),
                Some(target) => detail
                    .matrix
                    .iter()
                    .find(|row| row.target == target && row.client == "xray")
                    .map(|row| &row.measurement),
            };
            let observations = measurement.map_or(0, |row| row.effective_observations);
            let stage =
                |id| measurement.and_then(|row| row.stages.iter().find(|stage| stage.id == id));
            Quality {
                endpoint_id: detail.endpoint_id,
                observations,
                reliability: measurement
                    .filter(|_| observations != 0)
                    .map(|row| 100.0 * f64::from(row.passed) / f64::from(observations)),
                latency_ms: stage("telegram").and_then(|stage| stage.median_ms),
                mbps: stage("throughput").and_then(|stage| stage.median_mbps),
                source: target.map_or("Все сети", Target::label),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_order_default_and_first_matching_xray_row() {
        let stage = [
            Stage {
                id: "telegram",
                median_ms: Some(12.0),
                median_mbps: None,
            },
            Stage {
                id: "throughput",
                median_ms: None,
                median_mbps: Some(5.5),
            },
        ];
        let matrix = [
            MatrixRow {
                target: Target::Mac,
                client: "not-xray",
                measurement: Measurement {
                    effective_observations: 9,
                    passed: 9,
                    stages: &[],
                },
            },
            MatrixRow {
                target: Target::Mac,
                client: "xray",
                measurement: Measurement {
                    effective_observations: 4,
                    passed: 3,
                    stages: &stage,
                },
            },
        ];
        let details = [
            Detail {
                endpoint_id: "one.invalid",
                summary: Some(Measurement {
                    effective_observations: 0,
                    passed: 0,
                    stages: &stage,
                }),
                matrix: &matrix,
            },
            Detail {
                endpoint_id: "two.invalid",
                summary: None,
                matrix: &[],
            },
        ];
        let all = quality_overlay(&details, None);
        assert_eq!(
            all[0],
            Quality {
                endpoint_id: "one.invalid",
                observations: 0,
                reliability: None,
                latency_ms: Some(12.0),
                mbps: Some(5.5),
                source: "Все сети"
            }
        );
        let mac = quality_overlay(&details, Some(Target::Mac));
        assert_eq!(
            mac[0],
            Quality {
                endpoint_id: "one.invalid",
                observations: 4,
                reliability: Some(75.0),
                latency_ms: Some(12.0),
                mbps: Some(5.5),
                source: "Mac"
            }
        );
        assert_eq!(
            mac[1],
            Quality {
                endpoint_id: "two.invalid",
                observations: 0,
                reliability: None,
                latency_ms: None,
                mbps: None,
                source: "Mac"
            }
        );
        assert_eq!(
            quality_overlay(&details, Some(Target::Android))[0].source,
            "Android"
        );
        assert_eq!(
            quality_overlay(&details, Some(Target::Lan))[0].source,
            "LAN"
        );
    }
}

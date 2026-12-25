//! Reads the existing panel telemetry without touching network, auth or state.
use super::{quality_overlay, Detail, MatrixRow, Measurement, Quality, Stage, Target};
use crate::{
    subscription_pg_port::AccountDetails, subscription_sqlx_http::ranking::AssignedEndpoint,
    subscription_token::ScopedBundle,
};
use ::sqlx::{postgres::PgRow, types::Json, PgPool, Row};
use serde_json::Value;

const WINDOW_DAYS: i32 = 3;
// Preserve the exact SQL window, aggregation precision and matrix row order
// of getVpnTestEndpointDetail. The Rust renderer projects only wire fields.
const SUMMARY: &str = r#"with endpoint_results as (
       select count(*)::int as total_observations,
              count(*) filter (where coalesce((payload->>'eligible')::boolean, false))::int as passed,
              count(*) filter (where nullif(payload->>'error', '') is not null)::int as runner_errors
         from vpn_test_events
        where event_type = 'endpoint_finished'
          and endpoint_id = $1
          and event_timestamp >= now() - ($2::int * interval '1 day')
     ), stage_aggregates as (
       select stage,
              count(*)::int as total,
              count(*) filter (where coalesce((payload->>'contentOk')::boolean, (payload->>'content_ok')::boolean, (payload->>'ok')::boolean, false))::int as passed,
              count(*) filter (where coalesce((payload->>'reachable')::boolean, (payload->>'ok')::boolean, false))::int as reachable,
              round(avg(coalesce(nullif(payload->>'latencyMs', '')::numeric, nullif(payload->>'latency_ms', '')::numeric)))::int as mean_ms,
              round((percentile_cont(0.5) within group (order by coalesce(nullif(payload->>'latencyMs', '')::numeric, nullif(payload->>'latency_ms', '')::numeric)) filter (where coalesce(nullif(payload->>'latencyMs', '')::numeric, nullif(payload->>'latency_ms', '')::numeric) is not null))::numeric)::int as median_ms,
              round((percentile_cont(0.95) within group (order by coalesce(nullif(payload->>'latencyMs', '')::numeric, nullif(payload->>'latency_ms', '')::numeric)) filter (where coalesce(nullif(payload->>'latencyMs', '')::numeric, nullif(payload->>'latency_ms', '')::numeric) is not null))::numeric)::int as p95_ms,
              round(avg(nullif(payload->>'mbps', '')::numeric), 2)::float8 as mean_mbps,
              round((percentile_cont(0.5) within group (order by nullif(payload->>'mbps', '')::numeric) filter (where nullif(payload->>'mbps', '')::numeric is not null))::numeric, 2)::float8 as median_mbps,
              round((percentile_cont(0.95) within group (order by nullif(payload->>'mbps', '')::numeric) filter (where nullif(payload->>'mbps', '')::numeric is not null))::numeric, 2)::float8 as p95_mbps
         from vpn_test_events
        where event_type = 'stage_finished'
          and endpoint_id = $1
          and event_timestamp >= now() - ($2::int * interval '1 day')
        group by stage
     )
     select $1::text as endpoint_id,
            round((100.0 * e.passed / nullif(e.total_observations - e.runner_errors, 0))::numeric, 1)::float8 as score,
            e.total_observations,
            e.passed,
            (e.total_observations - e.runner_errors)::int as effective_observations,
            (e.total_observations - e.runner_errors - e.passed)::int as endpoint_failures,
            e.runner_errors,
            coalesce(jsonb_agg(jsonb_build_object(
              'stageId', s.stage,
              'total', s.total,
              'passed', s.passed,
              'reachable', s.reachable,
              'meanMs', s.mean_ms,
              'medianMs', s.median_ms,
              'p95Ms', s.p95_ms,
              'meanMbps', s.mean_mbps,
              'medianMbps', s.median_mbps,
              'p95Mbps', s.p95_mbps
            ) order by s.stage) filter (where s.stage is not null), '[]'::jsonb) as stage_stats
       from endpoint_results e
       left join stage_aggregates s on true
      group by e.total_observations, e.passed, e.runner_errors"#;

const MATRIX: &str = r#"with endpoint_results as (
       select target_id, network_class, client, access_method, wire_method, host_role,
              count(*)::int as total_observations,
              count(*) filter (where coalesce((payload->>'eligible')::boolean, false))::int as passed,
              count(*) filter (where nullif(payload->>'error', '') is not null)::int as runner_errors
         from vpn_test_events
        where event_type = 'endpoint_finished'
          and endpoint_id = $1
          and event_timestamp >= now() - ($2::int * interval '1 day')
        group by target_id, network_class, client, access_method, wire_method, host_role
     ), stage_aggregates as (
       select target_id, network_class, client, access_method, wire_method, host_role, stage,
              count(*)::int as total,
              count(*) filter (where coalesce((payload->>'contentOk')::boolean, (payload->>'content_ok')::boolean, (payload->>'ok')::boolean, false))::int as passed,
              count(*) filter (where coalesce((payload->>'reachable')::boolean, (payload->>'ok')::boolean, false))::int as reachable,
              round(avg(coalesce(nullif(payload->>'latencyMs', '')::numeric, nullif(payload->>'latency_ms', '')::numeric)))::int as mean_ms,
              round((percentile_cont(0.5) within group (order by coalesce(nullif(payload->>'latencyMs', '')::numeric, nullif(payload->>'latency_ms', '')::numeric)) filter (where coalesce(nullif(payload->>'latencyMs', '')::numeric, nullif(payload->>'latency_ms', '')::numeric) is not null))::numeric)::int as median_ms,
              round((percentile_cont(0.95) within group (order by coalesce(nullif(payload->>'latencyMs', '')::numeric, nullif(payload->>'latency_ms', '')::numeric)) filter (where coalesce(nullif(payload->>'latencyMs', '')::numeric, nullif(payload->>'latency_ms', '')::numeric) is not null))::numeric)::int as p95_ms,
              round(avg(nullif(payload->>'mbps', '')::numeric), 2)::float8 as mean_mbps,
              round((percentile_cont(0.5) within group (order by nullif(payload->>'mbps', '')::numeric) filter (where nullif(payload->>'mbps', '')::numeric is not null))::numeric, 2)::float8 as median_mbps,
              round((percentile_cont(0.95) within group (order by nullif(payload->>'mbps', '')::numeric) filter (where nullif(payload->>'mbps', '')::numeric is not null))::numeric, 2)::float8 as p95_mbps
         from vpn_test_events
        where event_type = 'stage_finished'
          and endpoint_id = $1
          and event_timestamp >= now() - ($2::int * interval '1 day')
        group by target_id, network_class, client, access_method, wire_method, host_role, stage
     )
     select $1::text as endpoint_id,
            e.target_id, e.network_class, e.client, e.access_method, e.wire_method, e.host_role,
            round((100.0 * e.passed / nullif(e.total_observations - e.runner_errors, 0))::numeric, 1)::float8 as score,
            e.total_observations,
            e.passed,
            (e.total_observations - e.runner_errors)::int as effective_observations,
            (e.total_observations - e.runner_errors - e.passed)::int as endpoint_failures,
            e.runner_errors,
            coalesce(jsonb_agg(jsonb_build_object(
              'stageId', s.stage,
              'total', s.total,
              'passed', s.passed,
              'reachable', s.reachable,
              'meanMs', s.mean_ms,
              'medianMs', s.median_ms,
              'p95Ms', s.p95_ms,
              'meanMbps', s.mean_mbps,
              'medianMbps', s.median_mbps,
              'p95Mbps', s.p95_mbps
            ) order by s.stage) filter (where s.stage is not null), '[]'::jsonb) as stage_stats
       from endpoint_results e
       left join stage_aggregates s using (target_id, network_class, client, access_method, wire_method, host_role)
      group by e.target_id, e.network_class, e.client, e.access_method, e.wire_method, e.host_role,
               e.total_observations, e.passed, e.runner_errors
      order by score desc nulls last, e.target_id, e.client, e.access_method, e.wire_method"#;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HappQualityReadFailure;

pub struct SqlxHappQuality {
    primary: PgPool,
}

impl SqlxHappQuality {
    pub fn new(primary: &PgPool) -> Self {
        Self {
            primary: primary.clone(),
        }
    }

    /// The capability boundary is the already admitted and ordered bundle;
    /// only each endpoint ID is passed to the telemetry SELECTs.
    pub async fn load_scoped<'a>(
        &self,
        bundle: &'a ScopedBundle<AccountDetails, AssignedEndpoint>,
        target: Option<Target>,
    ) -> Result<Vec<Quality<'a>>, HappQualityReadFailure> {
        let mut out = Vec::with_capacity(bundle.endpoints.len());
        for endpoint in &bundle.endpoints {
            out.push(
                self.load_one(&endpoint.id, target)
                    .await
                    .map_err(|_| HappQualityReadFailure)?,
            );
        }
        Ok(out)
    }

    async fn load_one<'a>(
        &self,
        endpoint_id: &'a str,
        target: Option<Target>,
    ) -> Result<Quality<'a>, ::sqlx::Error> {
        // Both existing SELECTs run in legacy order, including for targeted requests.
        let summary = ::sqlx::query(SUMMARY)
            .bind(endpoint_id)
            .bind(WINDOW_DAYS)
            .fetch_optional(&self.primary)
            .await?;
        let matrix = ::sqlx::query(MATRIX)
            .bind(endpoint_id)
            .bind(WINDOW_DAYS)
            .fetch_all(&self.primary)
            .await?;
        let summary = summary
            .as_ref()
            .map(StoredMeasurement::decode)
            .transpose()?;
        let matrix = matrix
            .iter()
            .map(StoredMatrix::decode)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(project(endpoint_id, summary.as_ref(), &matrix, target))
    }
}

struct StoredStage {
    id: String,
    median_ms: Option<f64>,
    median_mbps: Option<f64>,
}

struct StoredMeasurement {
    effective_observations: u32,
    passed: u32,
    stages: Vec<StoredStage>,
}

struct StoredMatrix {
    target: Option<Target>,
    client: String,
    measurement: StoredMeasurement,
}

fn contract() -> ::sqlx::Error {
    ::sqlx::Error::Protocol("invalid stored Happ quality".into())
}

impl StoredMeasurement {
    fn decode(row: &PgRow) -> Result<Self, ::sqlx::Error> {
        let Json(stages) = row.try_get::<Json<Value>, _>("stage_stats")?;
        let stages = stages
            .as_array()
            .ok_or_else(contract)?
            .iter()
            .map(|stage| {
                let as_number = |key: &str| {
                    stage
                        .get(key)
                        .and_then(Value::as_f64)
                        .filter(|x| x.is_finite())
                };
                Ok::<_, ::sqlx::Error>(StoredStage {
                    id: stage
                        .get("stageId")
                        .and_then(Value::as_str)
                        .ok_or_else(contract)?
                        .into(),
                    median_ms: as_number("medianMs"),
                    median_mbps: as_number("medianMbps"),
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let counter = |name| -> Result<u32, ::sqlx::Error> {
            row.try_get::<i32, _>(name)
                .and_then(|n| u32::try_from(n).map_err(|_| contract()))
        };
        Ok(Self {
            effective_observations: counter("effective_observations")?,
            passed: counter("passed")?,
            stages,
        })
    }

    fn stages(&self) -> Vec<Stage<'_>> {
        self.stages
            .iter()
            .map(|s| Stage {
                id: &s.id,
                median_ms: s.median_ms,
                median_mbps: s.median_mbps,
            })
            .collect()
    }

    fn expanded<'a>(&self, stages: &'a [Stage<'a>]) -> Measurement<'a> {
        Measurement {
            effective_observations: self.effective_observations,
            passed: self.passed,
            stages,
        }
    }
}

impl StoredMatrix {
    fn decode(row: &PgRow) -> Result<Self, ::sqlx::Error> {
        let target = match row.try_get::<&str, _>("target_id")? {
            "external-mac" => Some(Target::Mac),
            "external-wireless-android" => Some(Target::Android),
            "lan-server44" => Some(Target::Lan),
            _ => None,
        };
        Ok(Self {
            target,
            client: row.try_get("client")?,
            measurement: StoredMeasurement::decode(row)?,
        })
    }
}

fn project<'a>(
    endpoint_id: &'a str,
    summary: Option<&StoredMeasurement>,
    matrix: &[StoredMatrix],
    target: Option<Target>,
) -> Quality<'a> {
    let summary_stages = summary.map(StoredMeasurement::stages).unwrap_or_default();
    let matrix_stages = matrix
        .iter()
        .map(|row| row.measurement.stages())
        .collect::<Vec<_>>();
    let matrix = matrix
        .iter()
        .zip(&matrix_stages)
        .filter_map(|(row, stages)| {
            Some(MatrixRow {
                target: row.target?,
                client: &row.client,
                measurement: row.measurement.expanded(stages),
            })
        })
        .collect::<Vec<_>>();
    let input = Detail {
        endpoint_id,
        summary: summary.map(|value| value.expanded(&summary_stages)),
        matrix: &matrix,
    };
    let quality = quality_overlay(&[input], target)
        .pop()
        .expect("exactly one endpoint");
    Quality {
        endpoint_id,
        observations: quality.observations,
        reliability: quality.reliability,
        latency_ms: quality.latency_ms,
        mbps: quality.mbps,
        source: quality.source,
    }
}

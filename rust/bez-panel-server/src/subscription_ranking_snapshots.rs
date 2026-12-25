//! Store adapter for the existing account-ranking evidence.
//! The caller owns the primary pool. Both queries are read-only and use
//! exactly the legacy three-day window and endpoint-health source.
use super::{EndpointHealth, EndpointScore, RankingEvidence, SubscriptionRankingEvidence};
use bez_domain::endpoint_score::endpoint_score;
use sqlx::{postgres::PgRow, PgPool, Row};
use std::time::{SystemTime, UNIX_EPOCH};

const WINDOW_DAYS: i32 = 3;

const SCORE_SQL: &str = r#"with endpoint_results as (
       select endpoint_id,
              count(*)::int as total_observations,
              count(*) filter (where coalesce((payload->>'eligible')::boolean, false))::int as passed,
              count(*) filter (where nullif(payload->>'error', '') is not null)::int as runner_errors
         from vpn_test_events
        where event_type = 'endpoint_finished'
          and endpoint_id is not null
          and event_timestamp >= now() - ($1::int * interval '1 day')
        group by endpoint_id
     ), stage_results as (
       select endpoint_id,
              coalesce(
                nullif(payload->>'latencyMs', '')::numeric,
                nullif(payload->>'latency_ms', '')::numeric
              ) as latency_ms
         from vpn_test_events
        where event_type = 'stage_finished'
          and stage = 'telegram'
          and endpoint_id is not null
          and event_timestamp >= now() - ($1::int * interval '1 day')
     ), stage_aggregates as (
       select endpoint_id,
              round((percentile_cont(0.5) within group (order by latency_ms)
                filter (where latency_ms is not null))::numeric)::int as telegram_median_ms,
              round((percentile_cont(0.95) within group (order by latency_ms)
                filter (where latency_ms is not null))::numeric)::int as telegram_p95_ms
         from stage_results
        group by endpoint_id
     )
     select e.endpoint_id,
            round((100.0 * e.passed / nullif(e.total_observations - e.runner_errors, 0))::numeric, 1)::float8 as score,
            e.passed,
            (e.total_observations - e.runner_errors)::int as effective_observations,
            (e.total_observations - e.runner_errors - e.passed)::int as endpoint_failures,
            e.runner_errors,
            s.telegram_median_ms,
            s.telegram_p95_ms
       from endpoint_results e
       left join stage_aggregates s using (endpoint_id)
      order by score desc nulls last, endpoint_id"#;

// Node-postgres gives legacy Date.parse a Date object for timestamptz. Its
// implicit string conversion omits fractional seconds. Apply the same floor
// before evaluating the working/fresh threshold. PG infinity is no evidence.
const HEALTH_SQL: &str = "select endpoint_id, latency_ms, pass_count, fail_count,
       case when isfinite(checked_at)
         then (floor(extract(epoch from checked_at)) * 1000)::bigint
         else null
       end as legacy_checked_at_ms
     from endpoint_health order by endpoint_id";

pub struct ScoreRow {
    pub endpoint_id: String,
    pub effective_observations: i32,
    pub reliability: Option<f64>,
    pub telegram_median_ms: Option<i32>,
}

pub struct HealthRow {
    pub endpoint_id: String,
    pub pass_count: i32,
    pub fail_count: i32,
    pub latency_ms: Option<i32>,
    pub legacy_checked_at_ms: Option<i64>,
}

/// Complete Node-equivalent score evidence for the test dashboard. The
/// account ranker consumes its existing three fields from these same rows,
/// so there is no second SQL authority or score formula.
#[derive(Debug, Clone, PartialEq)]
pub struct FullEndpointScore {
    pub endpoint_id: String,
    pub score: Option<f64>,
    pub passed: i32,
    pub effective_observations: i32,
    pub endpoint_failures: i32,
    pub runner_errors: i32,
    pub telegram_median_ms: Option<i32>,
    pub telegram_p95_ms: Option<i32>,
}

impl FullEndpointScore {
    pub fn to_json(&self) -> serde_json::Value {
        // JSON.stringify emits integral JS numbers without ".0".
        // endpoint_score bounds final scores to finite values in [0,100].
        let score = self.score.map(|value| {
            if value.fract() == 0.0 && (0.0..=100.0).contains(&value) {
                serde_json::json!(value as u64)
            } else {
                serde_json::json!(value)
            }
        });
        serde_json::json!({
            "endpointId": self.endpoint_id,
            "score": score,
            "passed": self.passed,
            "effectiveObservations": self.effective_observations,
            "endpointFailures": self.endpoint_failures,
            "runnerErrors": self.runner_errors,
            "telegramMedianMs": self.telegram_median_ms,
            "telegramP95Ms": self.telegram_p95_ms,
        })
    }
}

struct FullScoreRow {
    ranking: ScoreRow,
    passed: i32,
    endpoint_failures: i32,
    runner_errors: i32,
    telegram_p95_ms: Option<i32>,
}

fn project_full_score(row: FullScoreRow) -> FullEndpointScore {
    let ranking = row.ranking;
    FullEndpointScore {
        endpoint_id: ranking.endpoint_id,
        score: endpoint_score(
            ranking.reliability,
            ranking.telegram_median_ms.map(f64::from),
        ),
        passed: row.passed,
        effective_observations: ranking.effective_observations,
        endpoint_failures: row.endpoint_failures,
        runner_errors: row.runner_errors,
        telegram_median_ms: ranking.telegram_median_ms,
        telegram_p95_ms: row.telegram_p95_ms,
    }
}

fn full_score_row(row: PgRow) -> Result<FullScoreRow, sqlx::Error> {
    Ok(FullScoreRow {
        ranking: ScoreRow {
            endpoint_id: row.try_get("endpoint_id")?,
            effective_observations: row.try_get("effective_observations")?,
            reliability: row.try_get("score")?,
            telegram_median_ms: row.try_get("telegram_median_ms")?,
        },
        passed: row.try_get("passed")?,
        endpoint_failures: row.try_get("endpoint_failures")?,
        runner_errors: row.try_get("runner_errors")?,
        telegram_p95_ms: row.try_get("telegram_p95_ms")?,
    })
}

/// The caller supplies its already-admitted pool; this single query is read
/// only and retains the original SQL order (reliability, not final score).
pub async fn read_endpoint_scores(
    primary: &PgPool,
    days: i32,
) -> Result<Vec<FullEndpointScore>, sqlx::Error> {
    sqlx::query(SCORE_SQL)
        .bind(days)
        .fetch_all(primary)
        .await?
        .into_iter()
        .map(|row| full_score_row(row).map(project_full_score))
        .collect()
}

fn health_row(row: PgRow) -> Result<HealthRow, sqlx::Error> {
    Ok(HealthRow {
        endpoint_id: row.try_get("endpoint_id")?,
        pass_count: row.try_get("pass_count")?,
        fail_count: row.try_get("fail_count")?,
        latency_ms: row.try_get("latency_ms")?,
        legacy_checked_at_ms: row.try_get("legacy_checked_at_ms")?,
    })
}

fn project_scores(scores: Vec<ScoreRow>) -> Vec<EndpointScore> {
    scores
        .into_iter()
        .map(|row| EndpointScore {
            endpoint_id: row.endpoint_id,
            effective_observations: row.effective_observations,
            score: endpoint_score(row.reliability, row.telegram_median_ms.map(f64::from)),
        })
        .collect()
}

fn project_health(health: Vec<HealthRow>) -> Vec<EndpointHealth> {
    health
        .into_iter()
        .map(|row| EndpointHealth {
            endpoint_id: row.endpoint_id,
            pass_count: row.pass_count,
            fail_count: row.fail_count,
            latency_ms: row.latency_ms.map(f64::from),
            checked_at_ms: row.legacy_checked_at_ms,
        })
        .collect()
}

pub fn project_snapshot(
    now_ms: i64,
    scores: Vec<ScoreRow>,
    health: Vec<HealthRow>,
) -> RankingEvidence {
    RankingEvidence {
        now_ms,
        scores: project_scores(scores),
        health: project_health(health),
    }
}

fn system_clock_ms() -> Result<i64, sqlx::Error> {
    let bad_time = || sqlx::Error::Protocol("invalid subscription ranking wall clock".into());
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| bad_time())?;
    i64::try_from(elapsed.as_millis()).map_err(|_| bad_time())
}

pub struct SqlxRankingEvidence<C = fn() -> Result<i64, sqlx::Error>> {
    clock: C,
}

impl Default for SqlxRankingEvidence<fn() -> Result<i64, sqlx::Error>> {
    fn default() -> Self {
        Self::with_clock(system_clock_ms)
    }
}

impl<C: Fn() -> Result<i64, sqlx::Error> + Send + Sync> SqlxRankingEvidence<C> {
    pub fn with_clock(clock: C) -> Self {
        Self { clock }
    }
}

impl<C: Fn() -> Result<i64, sqlx::Error> + Send + Sync> SubscriptionRankingEvidence
    for SqlxRankingEvidence<C>
{
    async fn load(&self, primary: &PgPool) -> Result<RankingEvidence, sqlx::Error> {
        let scores = read_endpoint_scores(primary, WINDOW_DAYS);
        let health = sqlx::query(HEALTH_SQL).fetch_all(primary);
        let (scores, health) = tokio::try_join!(scores, health)?;
        let scores = scores
            .into_iter()
            .map(|row| EndpointScore {
                endpoint_id: row.endpoint_id,
                effective_observations: row.effective_observations,
                score: row.score,
            })
            .collect();
        let health = project_health(
            health
                .into_iter()
                .map(health_row)
                .collect::<Result<_, _>>()?,
        );
        // The TS sorter samples Date.now only after both evidence sources and
        // the score projection finish. Do not mix in the DB's query clock.
        Ok(RankingEvidence {
            now_ms: (self.clock)()?,
            scores,
            health,
        })
    }
}

#[cfg(all(
    feature = "native-login-runtime",
    feature = "native-install-grants",
    target_os = "linux"
))]
pub(crate) async fn load_ranking_in_connection(
    conn: &mut sqlx::PgConnection,
    clock: impl FnOnce() -> Result<i64, sqlx::Error>,
) -> Result<RankingEvidence, sqlx::Error> {
    let scores = sqlx::query(SCORE_SQL)
        .bind(WINDOW_DAYS)
        .fetch_all(&mut *conn)
        .await?
        .into_iter()
        .map(|row| full_score_row(row).map(|r| r.ranking))
        .collect::<Result<Vec<_>, _>>()?;
    let health = sqlx::query(HEALTH_SQL)
        .fetch_all(&mut *conn)
        .await?
        .into_iter()
        .map(health_row)
        .collect::<Result<Vec<_>, _>>()?;
    let scores = project_scores(scores);
    let health = project_health(health);
    Ok(RankingEvidence {
        now_ms: clock()?,
        scores,
        health,
    })
}

/// A single concrete scope provider over the existing admission assignment SQL,
/// ranking snapshot queries and legacy ordering rules.
pub type SqlxSubscriptionScope<C, L> = crate::subscription_sqlx::SqlxScopedEndpointProvider<
    super::AccountEndpointRanking<SqlxRankingEvidence<C>, L>,
>;

/// Construct the native subscription scope for use with the approved primary
/// pool. The caller supplies its clock and matching Node/ICU collation; there
/// is no implicit locale, alternative sort, pool creation, or startup mount.
pub fn sqlx_subscription_scope<C, L>(clock: C, legacy_id_cmp: L) -> SqlxSubscriptionScope<C, L>
where
    C: Fn() -> Result<i64, sqlx::Error> + Send + Sync,
    L: Fn(&str, &str) -> std::cmp::Ordering + Send + Sync,
{
    super::AccountEndpointRanking::scoped_provider(
        SqlxRankingEvidence::with_clock(clock),
        legacy_id_cmp,
    )
}

#[cfg(test)]
mod full_score_tests {
    use super::*;
    #[test]
    fn full_projection_preserves_every_evidence_field() {
        let row = project_full_score(FullScoreRow {
            ranking: ScoreRow {
                endpoint_id: "fixture".into(),
                effective_observations: 2,
                reliability: Some(150.0),
                telegram_median_ms: Some(100),
            },
            passed: 3,
            endpoint_failures: -1,
            runner_errors: 1,
            telegram_p95_ms: Some(150),
        });
        assert_eq!(row.score, endpoint_score(Some(150.0), Some(100.0)));
        assert_eq!(row.passed, 3);
        assert_eq!(row.effective_observations, 2);
        assert_eq!(row.endpoint_failures, -1);
        assert_eq!(row.runner_errors, 1);
        assert_eq!(row.telegram_p95_ms, Some(150));
    }
}

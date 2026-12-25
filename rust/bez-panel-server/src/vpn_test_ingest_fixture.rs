//! Native event/run transaction, admitted only to the dedicated disposable
//! Unix-socket fixture. No HTTP entrypoint or production credential source.
use crate::{
    vpn_test_contract::{finish_status, EventStatus},
    vpn_test_ingest_write_plan::{prepare, SummaryPlan, WritePlan},
};
use serde_json::{json, Value};
use sqlx::{postgres::PgArguments, query::Query, PgPool, Postgres};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Scope,
    Invalid,
    Conflict,
    Unavailable,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Recorded,
    Replay,
}

const SCOPE: &str = r#"
select current_user='telemetry_fixture_writer'
 and current_database()='telemetry_fixture' and current_setting('listen_addresses')=''
 and inet_server_addr() is null and inet_client_addr() is null
 and current_setting('default_transaction_read_only')='off'
 and exists(select 1 from pg_catalog.pg_roles where rolname=current_user
   and not rolsuper and not rolcreaterole and not rolreplication and not rolbypassrls)
 and has_table_privilege('vpn_test_events','SELECT')
 and has_column_privilege('vpn_test_events','event_id','INSERT')
 and not has_any_column_privilege('vpn_test_events','UPDATE')
 and not has_table_privilege('vpn_test_events','DELETE,TRUNCATE')
 and has_table_privilege('vpn_test_runs','SELECT')
 and has_column_privilege('vpn_test_runs','run_id','INSERT')
 and has_column_privilege('vpn_test_runs','status','UPDATE')
 and not has_column_privilege('vpn_test_runs','run_id','UPDATE')
 and not has_table_privilege('vpn_test_runs','DELETE,TRUNCATE')
"#;
const INSERT: &str = r#"
insert into vpn_test_events(event_id,run_id,sequence,event_timestamp,event_type,profile,
 target_id,client,access_method,wire_method,host_role,network_class,endpoint_id,stage,payload)
values ($1,$2,$3,$4::text::timestamptz,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15::text::jsonb)
on conflict do nothing
"#;
const REPLAY: &str = r#"
select 1 from vpn_test_events where event_id=$1 and run_id=$2 and sequence=$3
 and event_timestamp=$4::text::timestamptz and event_type=$5 and profile=$6
 and target_id=$7 and client=$8 and access_method=$9 and wire_method=$10
 and host_role=$11 and network_class=$12 and endpoint_id is not distinct from $13
 and stage is not distinct from $14 and payload=$15::text::jsonb
"#;
const AGGREGATE: &str = r#"
select count(*)::int,
 count(*) filter(where coalesce((payload->>'eligible')::boolean,false))::int,
 count(*) filter(where payload ? 'error')::int
 from vpn_test_events where run_id=$1 and event_type='endpoint_finished'
"#;
const UPSERT: &str = r#"
insert into vpn_test_runs(run_id,profile,target_id,client,access_method,wire_method,
 host_role,network_class,engine,status,summary,artifact_url,started_at,finished_at,last_event_at)
values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11::text::jsonb,$12,$13::text::timestamptz,
 case when $14 then $13::text::timestamptz else null end,$13::text::timestamptz)
on conflict(run_id) do update set
 client=excluded.client,access_method=excluded.access_method,
 wire_method=excluded.wire_method,host_role=excluded.host_role,
 engine=coalesce(excluded.engine,vpn_test_runs.engine),
 status=case when $14 then excluded.status else vpn_test_runs.status end,
 summary=case when $14 then excluded.summary else vpn_test_runs.summary end,
 artifact_url=coalesce(excluded.artifact_url,vpn_test_runs.artifact_url),
 finished_at=case when $14 then excluded.finished_at else vpn_test_runs.finished_at end,
 last_event_at=greatest(vpn_test_runs.last_event_at,excluded.last_event_at)
"#;
fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key].as_str().expect("already validated event field")
}
fn event_query<'a>(sql: &'a str, plan: &'a WritePlan) -> Query<'a, Postgres, PgArguments> {
    let event = &plan.event;
    let target = &event["target"];
    sqlx::query(sql)
        .bind(text(event, "eventId"))
        .bind(text(event, "runId"))
        .bind(plan.sequence)
        .bind(text(event, "timestamp"))
        .bind(text(event, "type"))
        .bind(text(event, "profile"))
        .bind(text(target, "id"))
        .bind(text(target, "client"))
        .bind(text(target, "accessMethod"))
        .bind(text(target, "wireMethod"))
        .bind(text(target, "hostRole"))
        .bind(text(target, "networkClass"))
        .bind(event.get("endpoint").and_then(Value::as_str))
        .bind(event.get("stage").and_then(Value::as_str))
        .bind(plan.payload.to_string())
}
fn run_status(finished: bool, summary: &Value) -> &'static str {
    if !finished {
        return "running";
    }
    match finish_status(summary) {
        EventStatus::Passed => "passed",
        EventStatus::Degraded => "degraded",
        EventStatus::Failed => "failed",
        EventStatus::Error => "error",
    }
}

pub struct FixtureWriter {
    pool: PgPool,
    artifact_root: PathBuf,
}
impl FixtureWriter {
    pub async fn admit(pool: PgPool, artifact_root: &Path) -> Result<Self, Error> {
        if !artifact_root.is_absolute()
            || !sqlx::query_scalar::<_, bool>(SCOPE)
                .fetch_one(&pool)
                .await
                .map_err(|_| Error::Scope)?
        {
            return Err(Error::Scope);
        }
        Ok(Self {
            pool,
            artifact_root: artifact_root.to_owned(),
        })
    }
    pub async fn apply(&self, input: &Value) -> Result<Outcome, Error> {
        let plan = prepare(input, &self.artifact_root).map_err(|_| Error::Invalid)?;
        let event = &plan.event;
        let target = &event["target"];
        let run = text(event, "runId");
        let mut tx = self.pool.begin().await.map_err(|_| Error::Unavailable)?;
        if !sqlx::query_scalar::<_, bool>(SCOPE)
            .fetch_one(&mut *tx)
            .await
            .map_err(|_| Error::Scope)?
        {
            return Err(Error::Scope);
        }
        sqlx::query("set local lock_timeout='3s'")
            .execute(&mut *tx)
            .await
            .map_err(|_| Error::Unavailable)?;
        sqlx::query("set local statement_timeout='5s'")
            .execute(&mut *tx)
            .await
            .map_err(|_| Error::Unavailable)?;
        sqlx::query("select pg_advisory_xact_lock(hashtextextended($1,0))")
            .bind(run)
            .execute(&mut *tx)
            .await
            .map_err(|_| Error::Unavailable)?;
        let inserted = event_query(INSERT, &plan)
            .execute(&mut *tx)
            .await
            .map_err(|_| Error::Unavailable)?
            .rows_affected()
            == 1;
        if !inserted {
            let same = event_query(REPLAY, &plan)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|_| Error::Unavailable)?
                .is_some();
            if !same {
                return Err(Error::Conflict);
            }
            tx.commit().await.map_err(|_| Error::Unavailable)?;
            return Ok(Outcome::Replay);
        }
        let finished = plan.summary != SummaryPlan::None;
        let summary = match &plan.summary {
            SummaryPlan::None => json!({}),
            SummaryPlan::Supplied(value) => value.clone(),
            SummaryPlan::Aggregate => {
                let (total, eligible, errors) = sqlx::query_as::<_, (i32, i32, i32)>(AGGREGATE)
                    .bind(run)
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(|_| Error::Unavailable)?;
                json!({"total":total,"eligible":eligible,"errors":errors})
            }
        };
        sqlx::query(UPSERT)
            .bind(run)
            .bind(text(event, "profile"))
            .bind(text(target, "id"))
            .bind(text(target, "client"))
            .bind(text(target, "accessMethod"))
            .bind(text(target, "wireMethod"))
            .bind(text(target, "hostRole"))
            .bind(text(target, "networkClass"))
            .bind(plan.engine.as_deref())
            .bind(run_status(finished, &summary))
            .bind(summary.to_string())
            .bind(plan.artifact_url.as_deref())
            .bind(text(event, "timestamp"))
            .bind(finished)
            .execute(&mut *tx)
            .await
            .map_err(|_| Error::Unavailable)?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(Outcome::Recorded)
    }
}

//! Fixture-only endpoint-health writer over one qualified local transaction.
use crate::{
    account_lifecycle_role::{qualify, OwnerKind},
    disposable_pg_owner::{admit_disposable_cluster, FixtureOwnerKind},
    endpoint_health_ingest::HealthBatch,
};
use sqlx::{types::Json, PgPool};
use std::io;
const UPSERT: &str = r#"
insert into endpoint_health(endpoint_id,latency_ms,speed_mbps,exit_ip,pass_count,fail_count,sites,checked_at)
values($1,$2,($3::text)::numeric,$4,$5,$6,$7,now())
on conflict(endpoint_id) do update set latency_ms=$2,speed_mbps=($3::text)::numeric,
exit_ip=$4,pass_count=$5,fail_count=$6,sites=$7,checked_at=now()
"#;
pub enum HealthCommit {
    Committed(usize),
    RolledBack,
    Unconfirmed,
}
pub struct HealthFixtureOwner {
    pool: PgPool,
}
impl HealthFixtureOwner {
    pub async fn admit(pool: PgPool) -> io::Result<Self> {
        admit_disposable_cluster(&pool, FixtureOwnerKind::Health).await?;
        qualify(&pool, OwnerKind::HealthFixture).await?;
        Ok(Self { pool })
    }
    pub async fn store(&self, batch: HealthBatch) -> HealthCommit {
        let Ok(mut tx) = self.pool.begin().await else {
            return HealthCommit::Unconfirmed;
        };
        for row in batch.rows {
            if sqlx::query(UPSERT)
                .bind(row.endpoint)
                .bind(row.latency)
                .bind(row.speed.map(|v| v.to_string()))
                .bind(row.exit_ip)
                .bind(row.pass)
                .bind(row.fail)
                .bind(Json(row.sites))
                .execute(&mut *tx)
                .await
                .is_err()
            {
                return if tx.rollback().await.is_ok() {
                    HealthCommit::RolledBack
                } else {
                    HealthCommit::Unconfirmed
                };
            }
        }
        if tx.commit().await.is_ok() {
            HealthCommit::Committed(batch.received)
        } else {
            HealthCommit::Unconfirmed
        }
    }
}

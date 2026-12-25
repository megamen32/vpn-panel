//! Disposable account DELETE reuses the shared private fixture owner admission.
use crate::{
    account_lifecycle::canonical_account_id,
    account_lifecycle_role::{qualify, OwnerKind},
    disposable_pg_owner::{admit_disposable_cluster, FixtureOwnerKind},
};
use sqlx::PgPool;
use std::io;
pub fn strict_target(raw: &str) -> Option<i64> {
    canonical_account_id(raw).filter(|n| n.to_string() == raw)
}
pub struct DeleteFixtureOwner {
    pool: PgPool,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeleteResult {
    Committed,
    RolledBack,
    Unconfirmed,
}
impl DeleteFixtureOwner {
    pub async fn admit(pool: PgPool) -> io::Result<Self> {
        admit_disposable_cluster(&pool, FixtureOwnerKind::Delete).await?;
        qualify(&pool, OwnerKind::DeleteFixture).await?;
        Ok(Self { pool })
    }
    pub async fn delete(&self, id: i64) -> DeleteResult {
        let Ok(mut tx) = self.pool.begin().await else {
            return DeleteResult::Unconfirmed;
        };
        if sqlx::query("delete from accounts where id = $1 and role = 'user'")
            .bind(id)
            .execute(&mut *tx)
            .await
            .is_err()
        {
            return if tx.rollback().await.is_ok() {
                DeleteResult::RolledBack
            } else {
                DeleteResult::Unconfirmed
            };
        }
        if tx.commit().await.is_ok() {
            DeleteResult::Committed
        } else {
            DeleteResult::Unconfirmed
        }
    }
}

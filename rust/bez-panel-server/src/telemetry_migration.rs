//! Ordinary telemetry schema only. No startup or auth wiring.
//!
//! The caller supplies an existing, appropriately scoped PostgreSQL
//! connection. All 16 static statements succeed together or roll back.
use sqlx::{Connection, PgConnection};

const DDL: &str = include_str!("telemetry_migration.sql");

pub async fn migrate_telemetry_schema(connection: &mut PgConnection) -> Result<(), sqlx::Error> {
    let mut transaction = connection.begin().await?;
    sqlx::raw_sql(DDL).execute(&mut *transaction).await?;
    transaction.commit().await
}

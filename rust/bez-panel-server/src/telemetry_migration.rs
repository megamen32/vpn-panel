//! The tables of telemetry. The panel makes them when it starts.
//!
//! The caller supplies an existing, appropriately scoped PostgreSQL
//! connection. All 16 static statements succeed together or roll back, and
//! give up soon when somebody holds the tables: subscriptions wait for this.
use sqlx::{Connection, PgConnection};

const DDL: &str = include_str!("telemetry_migration.sql");
const PATIENCE: &str = "set local lock_timeout='2s'; set local statement_timeout='5s'";

pub async fn migrate_telemetry_schema(connection: &mut PgConnection) -> Result<(), sqlx::Error> {
    let mut transaction = connection.begin().await?;
    sqlx::raw_sql(PATIENCE).execute(&mut *transaction).await?;
    sqlx::raw_sql(DDL).execute(&mut *transaction).await?;
    transaction.commit().await
}

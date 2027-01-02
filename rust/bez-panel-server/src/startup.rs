//! Required schema and initial admin. Telemetry has its own optional transaction.
use super::{accounts, Store};
use std::io;

fn setting(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

fn schema_error(error: sqlx::Error) -> io::Error {
    io::Error::other(format!("panel schema migration failed: {error}"))
}

pub(super) async fn initialize(store: &Store) -> io::Result<()> {
    let mut tx = store.db.begin().await.map_err(schema_error)?;
    // Serialize concurrent first starts through the admin existence check.
    sqlx::raw_sql("select pg_advisory_xact_lock(hashtext('bez-panel-startup')::bigint)")
        .execute(&mut *tx)
        .await
        .map_err(schema_error)?;
    for ddl in [
        include_str!("startup.sql"),
        include_str!("endpoint_scope_audit.sql"),
        include_str!("traffic.sql"),
    ] {
        sqlx::raw_sql(ddl)
            .execute(&mut *tx)
            .await
            .map_err(schema_error)?;
    }
    if let Some(password) =
        setting("VPN_PANEL_ADMIN_PASSWORD").or_else(|| setting("VPN_PANEL_PASSWORD"))
    {
        let exists: bool =
            sqlx::query_scalar("select exists(select 1 from accounts where role='admin')")
                .fetch_one(&mut *tx)
                .await
                .map_err(schema_error)?;
        if !exists {
            let login = setting("VPN_PANEL_ADMIN_LOGIN").unwrap_or_else(|| "admin".into());
            let hash = accounts::password_hash(store, password)
                .await
                .map_err(|_| io::Error::other("admin password hashing failed"))?;
            sqlx::query("insert into accounts(login,display_name,password_hash,role) values ($1,'Admin',$2,'admin')")
                .bind(login).bind(hash).execute(&mut *tx).await
                .map_err(|_| io::Error::other("admin bootstrap failed"))?;
        }
    }
    tx.commit().await.map_err(schema_error)
}

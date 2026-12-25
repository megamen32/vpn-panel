#![cfg(all(unix, feature = "subscription-pg-sqlx"))]

pub use bez_panel_server::session_admission;
#[path = "../src/session_sqlx.rs"]
mod session_sqlx;

use session_admission::{end_session, read_session, Logout, Role, SessionPrincipal};
use session_sqlx::{SessionPgError, SqlxSessionStore};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use std::{os::unix::fs::FileTypeExt, path::PathBuf, time::Duration};

fn disposable_options() -> PgConnectOptions {
    let lab =
        PathBuf::from(std::env::var_os("VPN_PANEL_SQLX_TEST_LAB").expect("disposable fixture lab"))
            .canonicalize()
            .unwrap();
    let socket = PathBuf::from(
        std::env::var_os("VPN_PANEL_SQLX_TEST_SOCKET").expect("private fixture socket"),
    )
    .canonicalize()
    .unwrap();
    let port: u16 = std::env::var("VPN_PANEL_SQLX_TEST_PORT")
        .unwrap()
        .parse()
        .unwrap();
    assert!(lab.starts_with("/mnt/seagate-exos-6tb/gptadmin-mcp-qa-20261209/.tmp"));
    assert!(socket.starts_with(&lab));
    assert_eq!(port, 55448);
    assert!(std::fs::metadata(socket.join(format!(".s.PGSQL.{port}")))
        .unwrap()
        .file_type()
        .is_socket());
    assert!(socket.join(".vpn-panel-disposable-fixture").is_file());
    PgConnectOptions::new_without_pgpass()
        .socket(socket)
        .port(port)
        .username("fixture_owner")
        .database("postgres")
}

/// All rows are synthetic and session-local. The retained row forces a foreign-key
/// violation for one DELETE, so the fixture can prove the record was not removed.
// One prepared SQL statement avoids an Executor lifetime across mixed query/raw_sql
// awaits on Rust 1.82. The server checks transport before touching temporary state.
const SEED: &str = r#"
do $fixture_setup$
begin
  if inet_server_addr() is not null or current_setting('listen_addresses') <> '' then
    raise exception 'fixture transport refused';
  end if;
  perform set_config('search_path', 'pg_temp', false);
create temporary table accounts (
  id bigint primary key, role text not null, enabled boolean not null
);
create temporary table sessions (
  id text primary key, account_id bigint not null references accounts(id),
  expires_at timestamptz not null
);
create temporary table retained (
  sid text references sessions(id) on delete restrict
);
insert into accounts values (9001,'user',true), (9002,'admin',true),
  (9003,'user',false), (9004,'unexpected',true);
insert into sessions values
  ('fixture-active',9001,now()+interval '1 day'),
  ('fixture-admin',9002,now()+interval '1 day'),
  ('fixture-disabled',9003,now()+interval '1 day'),
  ('fixture-expired',9001,now()-interval '1 day'),
  ('fixture-at-boundary',9001,now()),
  ('fixture-retained',9001,now()+interval '1 day'),
  ('fixture-unknown-role',9004,now()+interval '1 day');
insert into retained values ('fixture-retained');
end;
$fixture_setup$ language plpgsql;
"#;

#[tokio::test]
#[ignore = "requires project HDD disposable PostgreSQL Unix-socket fixture"]
async fn exact_session_lookup_and_revoke() {
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(3))
        .after_connect(|conn, _| {
            Box::pin(async move {
                sqlx::query(SEED).execute(conn).await?;
                Ok(())
            })
        })
        .connect_with(disposable_options())
        .await
        .expect("isolated temporary tables");
    let store = SqlxSessionStore::from_pool(pool.clone());
    let lookup = |id| read_session(&store, id);
    for id in [
        None,
        Some(""),
        Some("fixture-missing"),
        Some("fixture-disabled"),
        Some("fixture-expired"),
        Some("fixture-at-boundary"),
    ] {
        assert_eq!(lookup(id).await, Ok(None));
    }
    for (id, account_id, role) in [
        ("fixture-active", "9001", Role::User),
        ("fixture-admin", "9002", Role::Admin),
    ] {
        assert_eq!(
            lookup(Some(id)).await,
            Ok(Some(SessionPrincipal {
                account_id: account_id.into(),
                role
            }))
        );
    }
    assert_eq!(
        lookup(Some("fixture-unknown-role")).await,
        Err(SessionPgError::InvalidRole)
    );

    let clear = Logout::ClearCookie {
        name: "vpn_panel_sid",
        path: "/",
    };
    assert_eq!(
        end_session(&store, Some("fixture-retained")).await,
        Err(SessionPgError::Revoke)
    );
    assert_eq!(
        lookup(Some("fixture-retained"))
            .await
            .map(|row| row.map(|principal| principal.role)),
        Ok(Some(Role::User))
    );
    for id in [
        None,
        Some(""),
        Some("fixture-missing"),
        Some("fixture-active"),
        Some("fixture-active"),
    ] {
        assert_eq!(end_session(&store, id).await, Ok(clear));
    }
    assert_eq!(lookup(Some("fixture-active")).await, Ok(None));
    assert_eq!(
        lookup(Some("fixture-admin"))
            .await
            .map(|row| row.map(|principal| principal.role)),
        Ok(Some(Role::Admin))
    );
    pool.close().await;
}

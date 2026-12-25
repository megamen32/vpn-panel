#![cfg(all(unix, feature = "subscription-pg-sqlx"))]

pub use bez_panel_server::session_admission;
#[path = "../src/account_mutation.rs"]
mod account_mutation;
#[path = "../src/account_pg_port.rs"]
mod account_pg_port;
#[path = "../src/account_sqlx.rs"]
mod account_sqlx;
#[path = "../src/account_update.rs"]
mod account_update;

use account_mutation::{apply_account_update, MutationError, MutationResult, Stage};
use account_pg_port::{PasswordHashPort, PgAccountError, PgAccountStore};
use account_sqlx::{SqlxAccountDriver, SqlxAccountError};
use account_update::{EnabledInput, EndpointIds, UpdateInput, UpdateMode};
use session_admission::{Role, SessionPrincipal};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;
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

/// Synthetic TEMP relations are setup atomically only on the guarded Unix socket.
const SEED: &str = r#"
do $account_fixture$
begin
  if inet_server_addr() is not null or current_setting('listen_addresses') <> '' then
    raise exception 'fixture transport refused';
  end if;
  perform set_config('search_path', 'pg_temp', false);
  create temporary table accounts (
    id bigint primary key, role text not null, enabled boolean not null,
    login text not null, display_name text, password_hash text, updated_at timestamptz
  );
  create temporary table vpn_clients (
    id bigint primary key, account_id bigint not null unique references accounts(id),
    enabled boolean not null, updated_at timestamptz
  );
  create temporary table endpoints (id text primary key, enabled boolean not null, config jsonb not null);
  create temporary table client_profiles (
    client_id bigint references vpn_clients(id), endpoint_id text references endpoints(id),
    primary key (client_id,endpoint_id)
  );
  insert into accounts (id,role,enabled,login) values
    (9001,'user',true,'fixture-user'), (9002,'admin',true,'fixture-admin');
  insert into vpn_clients (id,account_id,enabled) values (7001,9001,true),(7002,9002,true);
  insert into endpoints values
    ('obsolete-private',false,'{}'),
    ('retained-product',false,'{"public_catalog":true}'),
    ('assigned-private',false,'{}'),
    ('enabled-backfill',true,'{}');
  insert into client_profiles values (7001,'obsolete-private'),(7001,'retained-product');
end;
$account_fixture$ language plpgsql;
"#;

#[derive(Clone)]
struct NoPasswords;

impl PasswordHashPort for NoPasswords {
    type Error = &'static str;
    async fn hash(&self, _: &str) -> Result<String, Self::Error> {
        Err("fixture does not contain passwords")
    }
}

async fn snapshot(pool: &PgPool) -> (String, bool, bool, Vec<String>) {
    let (login, account_enabled, client_enabled): (String,bool,bool) = sqlx::query_as(
        "select a.login,a.enabled,vc.enabled from accounts a join vpn_clients vc on vc.account_id=a.id where a.id=9001",
    ).fetch_one(pool).await.expect("read synthetic account");
    let profiles = sqlx::query_scalar(
        "select endpoint_id from client_profiles where client_id=7001 order by endpoint_id",
    )
    .fetch_all(pool)
    .await
    .expect("read synthetic profiles");
    (login, account_enabled, client_enabled, profiles)
}

fn change(login: &str, enabled: bool, endpoint: &str) -> UpdateInput {
    UpdateInput {
        login: Some(login.into()),
        enabled: Some(EnabledInput::Bool(enabled)),
        endpoint_ids: Some(EndpointIds::One(endpoint.into())),
        ..UpdateInput::default()
    }
}

#[tokio::test]
#[ignore = "requires project HDD disposable PostgreSQL Unix-socket fixture"]
async fn exact_account_write_scope_and_sql_rollback() {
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
    let store = PgAccountStore {
        driver: SqlxAccountDriver::from_primary(pool.clone()),
        password: NoPasswords,
    };
    let admin = SessionPrincipal {
        account_id: "9002".into(),
        role: Role::Admin,
    };

    for id in ["9002", "9999"] {
        assert_eq!(
            apply_account_update(
                &store,
                Some(&admin),
                id,
                UpdateMode::JsonPatch,
                change("not-written", false, "assigned-private")
            )
            .await,
            Ok(MutationResult::NotFound)
        );
    }
    let untouched_admin: (String,bool,bool) = sqlx::query_as(
        "select a.login,a.enabled,vc.enabled from accounts a join vpn_clients vc on vc.account_id=a.id where a.id=9002",
    ).fetch_one(&pool).await.unwrap();
    assert_eq!(untouched_admin, (String::from("fixture-admin"), true, true));

    assert_eq!(
        apply_account_update(
            &store,
            Some(&admin),
            "9001",
            UpdateMode::JsonPatch,
            change("fixture-updated", false, "assigned-private")
        )
        .await,
        Ok(MutationResult::Updated)
    );
    let committed = snapshot(&pool).await;
    assert_eq!(
        committed,
        (
            String::from("fixture-updated"),
            false,
            false,
            vec![
                String::from("assigned-private"),
                String::from("enabled-backfill"),
                String::from("retained-product")
            ]
        )
    );

    assert_eq!(
        apply_account_update(
            &store,
            Some(&admin),
            "9001",
            UpdateMode::JsonPatch,
            change(
                "fixture-never-committed",
                true,
                "unknown-synthetic-endpoint"
            )
        )
        .await,
        Err(MutationError::RolledBack {
            stage: Stage::Profiles,
            source: PgAccountError::Db(SqlxAccountError::Write)
        })
    );
    assert_eq!(snapshot(&pool).await, committed);
    pool.close().await;
}

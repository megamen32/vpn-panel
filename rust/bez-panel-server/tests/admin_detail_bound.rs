#![cfg(all(
    unix,
    feature = "native-install-grants",
    feature = "subscription-pg-sqlx"
))]
use bez_panel_server::{
    account_install::InstallerPublication,
    admin_user_detail_display::{
        project_detail, AdminDetailOutcome, DetailClock, SqlxAdminDetailReader,
    },
};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use std::{
    fs::{self, DirBuilder},
    os::unix::fs::{DirBuilderExt, FileTypeExt},
    path::PathBuf,
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};
const PORT: &str = "55463";
const OWNER: &str = "fixture_owner";

struct Lab {
    root: PathBuf,
    bin: PathBuf,
}

impl Lab {
    fn command(&self, name: &str) -> Command {
        let mut command = Command::new(self.bin.join(name));
        command.env_clear().current_dir(&self.root);
        command
    }

    fn start() -> Self {
        Self::start_in(std::path::Path::new("/tmp"))
    }

    fn start_in(base: &std::path::Path) -> Self {
        assert!(base.is_absolute());
        assert_ne!(std::env::var("USER").as_deref(), Ok("root"));
        let bin = PathBuf::from(
            std::env::var_os("BEZ_PANEL_DISPOSABLE_PG_BIN")
                .expect("explicit PostgreSQL fixture binary directory"),
        );
        assert!(bin.is_absolute());
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = base.join(format!("bez-admin-{}-{nonce}", std::process::id()));
        DirBuilder::new().mode(0o700).create(&root).unwrap();
        let lab = Self { root, bin };
        assert!(lab
            .command("initdb")
            .args(["-D", "data", "--no-locale", "-U", OWNER, "-A", "trust"])
            .output()
            .unwrap()
            .status
            .success());
        let options = format!("-k {} -p {PORT} -c listen_addresses=''", lab.root.display());
        let result = lab
            .command("pg_ctl")
            .args([
                "-D",
                "data",
                "-l",
                "postgres.log",
                "-w",
                "-o",
                &options,
                "start",
            ])
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert!(fs::metadata(lab.root.join(format!(".s.PGSQL.{PORT}")))
            .unwrap()
            .file_type()
            .is_socket());
        lab
    }

    fn sql(&self, statement: &str) {
        let result = self
            .command("psql")
            .arg("-X")
            .arg("--no-password")
            .arg("-h")
            .arg(&self.root)
            .args([
                "-p",
                PORT,
                "-U",
                OWNER,
                "-d",
                "postgres",
                "-v",
                "ON_ERROR_STOP=1",
                "-c",
                statement,
            ])
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        let stopped = self
            .command("pg_ctl")
            .args(["-D", "data", "-m", "fast", "-w", "stop"])
            .output()
            .is_ok_and(|output| output.status.success());
        if stopped || !self.root.join("data/postmaster.pid").exists() {
            let _ = fs::remove_dir_all(&self.root);
        }
    }
}

const SEED: &str = r#"
do $$ begin
  if inet_server_addr() is not null or current_setting('listen_addresses') <> '' then
    raise exception 'not an isolated fixture';
  end if;
end $$;
create table accounts (id bigint primary key, role text, login text, display_name text, enabled bool,
  routing_enabled bool, endpoint_scope text, created_at timestamptz);
create table sessions (id text primary key, account_id bigint, expires_at timestamptz);
create table vpn_clients (id bigint primary key, account_id bigint, xray_uuid uuid, enabled bool);
create table subscription_tokens (client_id bigint, token text, enabled bool, created_at timestamptz);
create table client_profiles (client_id bigint, endpoint_id text);
create table endpoints (id text primary key, sort_order integer);
create table happ_hwids (account_id bigint);
create table happ_installs (account_id bigint, status integer);
create table smart_dns_clients (account_id bigint, client_id text, enabled bool);
insert into accounts values
  (1,'admin','administrator','Fixture Admin',true,false,'all','2000-01-03'),
  (2,'user','old','Old Fixture',false,false,'all','2000-01-01'),
  (3,'user','new','New Fixture',true,true,'working','2000-01-02'),
  (4,'admin','off','Disabled Admin',false,false,'all','2000-01-03');
insert into sessions values
  ('eligible-admin',1,now()+interval '1 hour'),
  ('expired-admin',1,now()-interval '1 hour'),
  ('ordinary-user',3,now()+interval '1 hour'),
  ('disabled-admin',4,now()+interval '1 hour');
insert into vpn_clients values
  (21,2,'11111111-1111-1111-1111-111111111111',false),
  (31,3,'22222222-2222-2222-2222-222222222222',true);
insert into subscription_tokens values
  (31,'fixture-old',true,'2000-01-01'),
  (31,'fixture-current',true,'2000-01-02'),
  (31,'fixture-disabled',false,'2000-01-03');
insert into endpoints values ('second',20),('first',10);
insert into client_profiles values (31,'second'),(31,'first');
insert into happ_hwids values (3),(3);
insert into happ_installs values (3,7);
insert into smart_dns_clients values (3,'dns-fixture',true);
create table endpoint_health (
  endpoint_id text primary key, latency_ms integer, speed_mbps numeric(6,1), exit_ip text,
  pass_count integer not null, fail_count integer not null, sites jsonb not null, checked_at timestamptz not null
);
insert into endpoint_health values
  ('second',null,null,null,0,1,'[]','2026-01-03T22:04:05.0019Z'),
  ('first',132,19.5,'192.0.2.3',2,1,'[{"label":"fixture","code":"200","ms":9,"ok":true}]',
   '2026-01-04T06:04:05.123456+08:00');

"#;

#[tokio::test]
#[ignore = "explicit isolated PostgreSQL fixture"]
async fn detail_reads_only_admitted_same_target_credential_row() {
    let lab = Lab::start();
    lab.sql(SEED);
    lab.sql(r#"
 alter table accounts add column password_hash text not null default 'synthetic-hash';
 alter table endpoints add column label text not null default 'Fixture',add column kind text not null default 'relay',add column enabled bool not null default true;
 alter table happ_installs add column install_limit integer not null default 5,add column install_code text not null default 'fixtureHapp';
 update smart_dns_clients set client_id=repeat('ab',24) where account_id=3;
 insert into subscription_tokens values(21,'fixture-disabled-own',true,'2001-01-01');
 create role detail_reader login;
 create role detail_session login;
 grant select(id,role,enabled) on accounts to detail_session;
 grant select(id,account_id,expires_at) on sessions to detail_session;
 grant select(id,role,login,display_name,enabled,routing_enabled,endpoint_scope) on accounts to detail_reader;
 grant select(id,account_id,xray_uuid,enabled) on vpn_clients to detail_reader;
 grant select(client_id,token,enabled,created_at) on subscription_tokens to detail_reader;
 grant select(client_id,endpoint_id) on client_profiles to detail_reader;
 grant select(id,label,kind,enabled,sort_order) on endpoints to detail_reader;
 grant select(endpoint_id,pass_count,fail_count,checked_at) on endpoint_health to detail_reader;
 grant select(account_id,client_id,enabled) on smart_dns_clients to detail_reader;
 grant select(account_id,status,install_limit,install_code) on happ_installs to detail_reader;
 grant select(account_id) on happ_hwids to detail_reader;
 "#);
    let options = |role: &str| {
        PgConnectOptions::new_without_pgpass()
            .socket(&lab.root)
            .port(PORT.parse().unwrap())
            .username(role)
            .database("postgres")
    };
    let detail = PgPoolOptions::new()
        .max_connections(1)
        .connect_with(options("detail_reader"))
        .await
        .unwrap();
    let session = PgPoolOptions::new()
        .max_connections(1)
        .connect_with(options("detail_session"))
        .await
        .unwrap();
    let reader = SqlxAdminDetailReader::from_pools(detail.clone(), session.clone());
    for cookie in [
        None,
        Some("ordinary-user"),
        Some("expired-admin"),
        Some("disabled-admin"),
    ] {
        assert!(matches!(
            reader.load(cookie, "3").await.unwrap(),
            AdminDetailOutcome::Forbidden
        ));
    }
    for id in ["1", "999"] {
        assert!(matches!(
            reader.load(Some("eligible-admin"), id).await.unwrap(),
            AdminDetailOutcome::NotFound
        ));
    }
    let AdminDetailOutcome::Available(bound) =
        reader.load(Some("eligible-admin"), "3").await.unwrap()
    else {
        panic!("bound row")
    };
    assert_eq!(bound.account_id(), "3");
    assert_eq!(bound.view().login, "new");
    let publication = InstallerPublication {
        macos_arm64: false,
        macos_x64: false,
        windows_x64: false,
        windows_arm64: false,
    };
    let clock = DetailClock {
        now: 1_700_000_000,
        legacy_mac_nonce: [1; 16],
        desktop_mac_nonce: [2; 16],
        desktop_win_nonce: [3; 16],
    };
    let view = |target, bound, bundle| {
        project_detail(
            target,
            bound,
            bundle,
            "fixtureProvider",
            "https://panel.fixture.invalid",
            publication,
            &clock,
        )
    };
    assert!(view("2", &bound, None).is_none());
    assert!(view(
        "3",
        &bound,
        Some(("3", "fixture-old", "22222222-2222-2222-2222-222222222222"))
    )
    .is_none());
    let active = view(
        "3",
        &bound,
        Some((
            "3",
            "fixture-current",
            "22222222-2222-2222-2222-222222222222",
        )),
    )
    .unwrap();
    assert!(active.slots_visible);
    assert_eq!(
        active.token.unwrap().subscription,
        "https://panel.fixture.invalid/sub/fixture-current/plain"
    );
    let AdminDetailOutcome::Available(disabled) =
        reader.load(Some("eligible-admin"), "2").await.unwrap()
    else {
        panic!("disabled bound row")
    };
    let off = view("2", &disabled, None).unwrap();
    assert!(!off.slots_visible);
    assert_eq!(
        off.token.unwrap().subscription,
        "https://panel.fixture.invalid/sub/fixture-disabled-own/plain"
    );
    for query in [
        "select password_hash from accounts",
        "update happ_installs set status=99",
        "delete from accounts",
        "select * from sessions",
    ] {
        assert!(sqlx::query(query).execute(&detail).await.is_err());
    }
    lab.sql("drop table endpoint_health");
    assert!(reader.load(Some("eligible-admin"), "3").await.is_err());
    assert!(matches!(
        reader.load(Some("ordinary-user"), "3").await.unwrap(),
        AdminDetailOutcome::Forbidden
    ));
    detail.close().await;
    session.close().await;
}

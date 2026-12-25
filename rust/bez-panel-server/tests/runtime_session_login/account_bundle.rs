use super::*;
use bez_panel_server::{
    account_bundle_sqlx::SqlxAccountBundleSource, subscription_sqlx::ExistingScopePolicy,
    subscription_token::EndpointScope,
};

#[derive(Clone)]
struct FixtureAssignments;
impl ExistingScopePolicy for FixtureAssignments {
    type Endpoint = String;
    async fn load_ordered(
        &self,
        pool: &PgPool,
        sql: &'static str,
        client_id: &str,
        scope: EndpointScope,
    ) -> Result<Vec<String>, sqlx::Error> {
        use sqlx::Row;
        assert!(matches!(scope, EndpointScope::Working));
        let rows = sqlx::query(sql)
            .bind(client_id.parse::<i64>().unwrap())
            .fetch_all(pool)
            .await?;
        rows.iter().map(|row| row.try_get("id")).collect()
    }
}

pub(super) async fn qualify(owner: &PgPool, socket: &Path) {
    for statement in [
        "create role fixture_bundle_reader login noinherit",
        "alter table accounts add column display_name text not null default 'Fixture Customer'",
        "alter table accounts add column endpoint_scope text not null default 'working'",
        "create table vpn_clients(id bigint primary key, account_id bigint unique not null references accounts(id), xray_uuid uuid not null unique, enabled boolean not null)",
        "create table subscription_tokens(client_id bigint not null references vpn_clients(id), token text not null unique, enabled boolean not null, created_at timestamptz not null, last_used_at timestamptz)",
        "create table smart_dns_clients(account_id bigint primary key references accounts(id), client_id text not null, enabled boolean not null)",
        "create table endpoints (id text primary key, label text not null, kind text not null, address text not null, port integer not null, profile_id text not null, enabled boolean not null, sort_order integer not null, config jsonb not null)",
        "create table client_profiles (client_id bigint not null references vpn_clients(id), endpoint_id text not null references endpoints(id))",
        "insert into accounts(id,login,role,enabled,password_hash) select 5,'disabled-client','user',true,password_hash from accounts where id=1",
        "insert into accounts(id,login,role,enabled,password_hash) select 6,'without-token','user',true,password_hash from accounts where id=1",
        "insert into vpn_clients values (11,1,'00000000-0000-4000-8000-000000000011',true),(22,2,'00000000-0000-4000-8000-000000000022',true),(33,3,'00000000-0000-4000-8000-000000000033',true),(55,5,'00000000-0000-4000-8000-000000000055',false),(66,6,'00000000-0000-4000-8000-000000000066',true)",
        "insert into subscription_tokens values (11,'older-synthetic',true,now()-interval '2 hours',null),(11,'selected-synthetic',true,now()-interval '1 hour',null),(11,'disabled-synthetic',false,now(),null),(22,'other-synthetic',true,now(),null),(33,'disabled-owner-synthetic',true,now(),null),(55,'disabled-client-synthetic',true,now(),null),(66,'only-disabled-synthetic',false,now(),null)",
        "insert into endpoints values ('second','Second','vless-reality','example.test',443,'second',true,30,'{}'),('first','First','vless-reality','example.test',443,'first',true,10,'{}'),('other','Other','vless-reality','example.test',443,'other',true,5,'{}')",
        "insert into client_profiles values (11,'second'),(11,'first'),(22,'other')",
        "insert into smart_dns_clients values (1,'dns-synthetic',true),(2,'other-dns',false)",
        "grant usage on schema public to fixture_bundle_reader",
        "grant select(id,enabled,display_name,endpoint_scope) on accounts to fixture_bundle_reader",
        "grant select on vpn_clients,client_profiles,endpoints,smart_dns_clients to fixture_bundle_reader",
        "grant select(client_id,token,enabled,created_at) on subscription_tokens to fixture_bundle_reader",
    ] { sqlx::query(statement).execute(owner).await.unwrap(); }
    let reader = pool(socket, "fixture_bundle_reader").await;
    let source = SqlxAccountBundleSource::new(reader.clone(), FixtureAssignments);
    let account = source
        .load_for_admitted_account("1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(account.display_name, "Fixture Customer");
    assert_eq!(account.token, "selected-synthetic");
    assert_eq!(account.xray_uuid, "00000000-0000-4000-8000-000000000011");
    assert_eq!(account.endpoints, ["first", "second"]);
    let dns = account.smart_dns.unwrap();
    assert_eq!(dns.client_id, "dns-synthetic");
    assert!(dns.enabled);
    for unavailable in ["3", "5", "6", "42"] {
        assert!(source
            .load_for_admitted_account(unavailable)
            .await
            .unwrap()
            .is_none());
    }
    let touches: i64 = sqlx::query_scalar(
        "select count(*) from subscription_tokens where last_used_at is not null",
    )
    .fetch_one(owner)
    .await
    .unwrap();
    assert_eq!(touches, 0);
    reader.close().await;
}

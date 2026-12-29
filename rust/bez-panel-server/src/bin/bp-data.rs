//! Build with --features subscription-pg-sqlx. Credentials never go to stdout.
#[cfg(not(feature = "subscription-pg-sqlx"))]
fn main() {
    eprintln!("bp-data requires subscription-pg-sqlx");
    std::process::exit(1)
}

#[cfg(feature = "subscription-pg-sqlx")]
use data::{accounts, Store};
#[cfg(feature = "subscription-pg-sqlx")]
#[path = "../startup.rs"]
mod startup;

#[cfg(feature = "subscription-pg-sqlx")]
#[tokio::main(flavor = "current_thread")]
async fn main() {
    if data::run().await.is_err() {
        eprintln!("bp-data failed: check arguments, input files and database configuration");
        std::process::exit(1);
    }
}

#[cfg(feature = "subscription-pg-sqlx")]
mod data {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use rand::{rngs::OsRng, RngCore};
    use serde_json::{json, Value};
    use sha2::{Digest, Sha256};
    use sqlx::{postgres::PgPoolOptions, PgPool};
    use std::{env, fs, path::Path};
    type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
    pub(super) struct Store {
        pub(super) db: PgPool,
    }

    fn random<const N: usize>() -> Result<[u8; N]> {
        let mut bytes = [0; N];
        OsRng.try_fill_bytes(&mut bytes)?;
        Ok(bytes)
    }

    // Adapter for startup.rs: the HTTP accounts module depends on session workers.
    pub(super) mod accounts {
        use super::*;
        pub(crate) async fn password_hash(_: &Store, password: String) -> Result<String> {
            let salt = hex::encode(random::<16>()?);
            let mut output = [0; 64];
            let params = scrypt::Params::new(14, 8, 1, 64).map_err(|_| "scrypt parameters")?;
            scrypt::scrypt(password.as_bytes(), salt.as_bytes(), &params, &mut output)
                .map_err(|_| "scrypt")?;
            Ok(format!("scrypt${salt}${}", hex::encode(output)))
        }
    }

    async fn migrate(store: &Store) -> Result<()> {
        let secure = env::var_os("VPN_PANEL_SECURE_CONFIG")
            .unwrap_or_else(|| "/etc/vpn-panel/secure.json".into());
        let infra = bez_panel_server::operator::path();
        let config = serde_json::from_slice(&fs::read(infra)?)?;
        super::startup::initialize(store).await?;
        bez_panel_server::telemetry_migration::migrate_telemetry_schema(
            &mut *store.db.acquire().await?,
        )
        .await?;
        bez_panel_server::catalog_sync::sync_catalog_from_secure_config(
            &store.db,
            Path::new(&secure),
            &config,
        )
        .await?;
        println!("migrations complete");
        Ok(())
    }

    async fn xray(store: &Store, path: &str) -> Result<()> {
        let cfg: Value = serde_json::from_slice(&fs::read(path)?)?;
        let clients = cfg["inbounds"]
            .as_array()
            .ok_or("inbounds")?
            .iter()
            .filter_map(|v| v["settings"]["clients"].as_array())
            .flatten()
            .filter_map(|v| Some((v["id"].as_str()?.trim(), v["email"].as_str())))
            .filter(|(id, _)| !id.is_empty());
        let invalid = regex::Regex::new("[^a-z0-9_.-]+")?;
        let mut tx = store.db.begin().await?;
        let mut created = 0;
        let mut count = 0;
        for (uuid, email) in clients {
            count += 1;
            if sqlx::query_scalar::<_, bool>(
                "select exists(select from vpn_clients where xray_uuid=$1::text::uuid)",
            )
            .bind(uuid)
            .fetch_one(&mut *tx)
            .await?
            {
                continue;
            }
            let name = email.unwrap_or_default().to_lowercase();
            let base: String = invalid
                .replace_all(&name, "-")
                .trim_matches('-')
                .chars()
                .take(48)
                .collect();
            let mut login = if base.is_empty() {
                format!("vpn2-{count:02}")
            } else {
                base
            };
            if sqlx::query_scalar::<_, bool>("select exists(select from accounts where login=$1)")
                .bind(&login)
                .fetch_one(&mut *tx)
                .await?
            {
                login.push_str(&format!("-{count:02}"));
            }
            let hash =
                accounts::password_hash(store, URL_SAFE_NO_PAD.encode(random::<12>()?)).await?;
            sqlx::query("with a as (insert into accounts(login,display_name,password_hash,role) values($1,$1,$2,'user') returning id),
            c as (insert into vpn_clients(account_id,xray_uuid) select id,$3::text::uuid from a returning id),
            t as (insert into subscription_tokens(client_id,token) select id,$4 from c)
            insert into client_profiles(client_id,endpoint_id) select c.id,e.id from c cross join endpoints e")
            .bind(login).bind(hash).bind(uuid).bind(URL_SAFE_NO_PAD.encode(random::<32>()?)).execute(&mut *tx).await?;
            created += 1;
        }
        tx.commit().await?;
        println!("{}", json!({"count":count,"created":created}));
        Ok(())
    }

    fn text<'a>(v: &'a Value, keys: &[&str], fallback: &'a str) -> &'a str {
        keys.iter().find_map(|k| v[*k].as_str()).unwrap_or(fallback)
    }

    fn target(node: &str, engine: &str) -> Value {
        let (wire, network) = if ["android", "4g", "mobile"].iter().any(|s| node.contains(s)) {
            ("4g", "external-mobile")
        } else if node.contains("mac") || node.contains("external") {
            ("wire-external", "external-wired")
        } else {
            ("wire-internal", "lan")
        };
        let role = [
            ("android", "android"),
            ("mac", "mac"),
            ("44", "server-44"),
            ("88", "server-88"),
        ]
        .into_iter()
        .find(|(key, _)| node.contains(key))
        .map_or("server-100", |(_, role)| role);
        let client = if engine.contains("sing-box") {
            "sing-box"
        } else if engine.contains("smartdns") {
            "smartdns"
        } else {
            "xray"
        };
        json!({"id":node,"networkClass":network,"client":client,"accessMethod":"socks-proxy","wireMethod":wire,"hostRole":role})
    }

    fn events(run: &Value, endpoints: &[Value], path: &Path, engine: &str) -> Result<Vec<Value>> {
        let mut rows =
            vec![json!({"type":"run_started","payload":{"engine":engine,"artifactPath":path}})];
        let mut eligible = 0;
        let mut errors = 0;
        for ep in endpoints {
            let id = text(ep, &["endpoint", "id"], "unknown");
            if !ep["sites"].is_null() {
                for site in ep["sites"].as_array().ok_or("sites")? {
                    if !site.is_object() {
                        return Err("site".into());
                    }
                    rows.push(json!({"type":"stage_finished","endpoint":id,"stage":text(site,&["label","url"],"site"),"payload":site}));
                }
            }
            let error = !text(ep, &["error"], "").is_empty();
            let passed = ep["eligible"].as_bool().unwrap_or(
                !error && (ep["fail"].is_null() || ep["fail"] == 0 || ep["fail"] == "0"),
            );
            eligible += i64::from(passed);
            errors += i64::from(error);
            let mut payload = ep.as_object().ok_or("endpoint")?.clone();
            payload.insert("eligible".into(), passed.into());
            rows.push(json!({"type":"endpoint_finished","endpoint":id,"payload":payload}));
        }
        let total = endpoints.len() as i64;
        let summary = if run["summary"].is_object() {
            run["summary"].clone()
        } else {
            json!({"total":total,"eligible":eligible,"errors":errors,"failed":total-eligible-errors})
        };
        rows.push(json!({"type":"run_finished","payload":{"summary":summary,"artifactPath":path}}));
        Ok(rows)
    }

    async fn import_file(db: &PgPool, path: &Path) -> Result<bool> {
        let bytes = fs::read(path)?;
        let run: Value = serde_json::from_slice(&bytes)?;
        let ep = if run["endpoints"].is_null() {
            &run["results"]
        } else {
            &run["endpoints"]
        };
        if ep.is_null() {
            return Ok(false);
        }
        let endpoints = ep.as_array().ok_or("endpoints")?;
        if endpoints.is_empty() {
            return Ok(false);
        }
        let id = format!("legacy-{}", hex::encode(&Sha256::digest(&bytes)[..16]));
        let engine = text(&run, &["engine"], "legacy");
        let target = target(text(&run, &["node", "host"], "legacy-unknown"), engine);
        let profile = match run["profile"].as_str() {
            Some(p @ ("quick" | "health")) => p,
            _ => "benchmark",
        };
        let rows = events(&run, endpoints, path, engine)?;
        let summary = &rows[rows.len() - 1]["payload"]["summary"];
        let number = |key: &str| {
            summary[key]
                .as_i64()
                .or_else(|| summary[key].as_str()?.parse().ok())
                .unwrap_or(0)
        };
        let status = if number("errors") > 0 {
            "error"
        } else if number("eligible") > 0 {
            if number("eligible") == number("total") {
                "passed"
            } else {
                "degraded"
            }
        } else {
            "failed"
        };
        // One statement keeps the run and its ordered events atomic on malformed input.
        sqlx::query("with input as (select $1::text id,$2::text profile,$3::text::jsonb t,
        coalesce($4::text::timestamptz,now()) ts,$5::text::jsonb rows),
        events as (insert into vpn_test_events(event_id,run_id,sequence,event_timestamp,event_type,profile,target_id,client,access_method,wire_method,host_role,network_class,endpoint_id,stage,payload)
        select gen_random_uuid()::text,id,n::int,ts,e->>'type',profile,t->>'id',t->>'client',t->>'accessMethod',t->>'wireMethod',t->>'hostRole',t->>'networkClass',e->>'endpoint',e->>'stage',(e->'payload')||jsonb_build_object('target',t)
        from input,jsonb_array_elements(rows) with ordinality as items(e,n) on conflict do nothing)
        insert into vpn_test_runs(run_id,profile,target_id,client,access_method,wire_method,host_role,network_class,engine,status,summary,artifact_url,started_at,finished_at,last_event_at)
        select id,profile,t->>'id',t->>'client',t->>'accessMethod',t->>'wireMethod',t->>'hostRole',t->>'networkClass',$6,$7,rows->-1->'payload'->'summary','/api/admin/vpn-tests/runs/'||id||'/artifact',ts,ts,ts from input
        on conflict(run_id) do update set status=excluded.status,summary=excluded.summary,finished_at=coalesce(vpn_test_runs.finished_at,excluded.finished_at),artifact_url=excluded.artifact_url")
        .bind(id).bind(profile).bind(target.to_string()).bind(run["startedAt"].as_str().or(run["timestamp"].as_str())).bind(serde_json::to_string(&rows)?).bind(engine).bind(status).execute(db).await?;
        Ok(true)
    }

    async fn history(db: &PgPool) -> Result<()> {
        let mut scanned = 0;
        let mut imported = 0;
        let mut errors = 0;
        for root in ["bench-results", "vpn-testing/results"] {
            let dir = match fs::read_dir(env::current_dir()?.join(root)) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                other => other?,
            };
            for entry in dir {
                let entry = entry?;
                if entry.file_type()?.is_file()
                    && entry.path().extension().is_some_and(|x| x == "json")
                {
                    scanned += 1;
                    match import_file(db, &entry.path()).await {
                        Ok(true) => imported += 1,
                        Ok(false) => (),
                        Err(e)
                            if e.is::<sqlx::Error>()
                                && e.downcast_ref::<sqlx::Error>()
                                    .and_then(|e| e.as_database_error())
                                    .and_then(|e| e.code())
                                    .is_none_or(|code| !code.starts_with("22")) =>
                        {
                            return Err(e)
                        }
                        Err(_) => errors += 1,
                    }
                }
            }
        }
        println!(
            "{}",
            json!({"scanned":scanned,"imported":imported,"errors":errors})
        );
        Ok(())
    }

    pub(super) async fn run() -> Result<()> {
        let args: Vec<_> = env::args().skip(1).collect();
        let db = PgPoolOptions::new()
            .max_connections(1)
            .connect(&env::var("DATABASE_URL")?)
            .await?;
        let store = Store { db };
        match args.as_slice() {
            [cmd] if cmd == "migrate" => migrate(&store).await,
            [cmd, path] if cmd == "import:xray" => xray(&store, path).await,
            [cmd] if cmd == "import:test-history" => history(&store.db).await,
            _ => Err("usage".into()),
        }
    }
}

//! Startup reconciliation. Fleet secrets stay in the owner-only file.
use crate::private_json;
use bez_platform::model::infrastructure::EndpointCatalog;
use serde_json::{json, Value};
use sqlx::PgPool;
use std::{fs, io, os::unix::fs::PermissionsExt, path::Path};

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid startup catalog")
}
fn integer(v: &Value) -> io::Result<i32> {
    v.as_str()
        .and_then(|s| s.trim().parse().ok())
        .or_else(|| v.as_i64()?.try_into().ok())
        .ok_or_else(invalid)
}
fn legacy_entry(cfg: &Value) -> io::Result<Option<Value>> {
    if let Some(list) = cfg.get("vps_list") {
        if !list.as_array().ok_or_else(invalid)?.is_empty() {
            return Ok(None);
        }
    }
    let legacy = &cfg["vps"];
    let Some(host) = legacy["host"].as_str().filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let id: String = host
        .encode_utf16()
        .map(|u| match u8::try_from(u) {
            Ok(c) if c.is_ascii_alphanumeric() => c.to_ascii_lowercase() as char,
            _ => '-',
        })
        .collect();
    let field =
        |key: &str, default: &str| legacy.get(key).cloned().unwrap_or_else(|| json!(default));
    Ok(Some(json!({
        "id": id, "host": host,
        "port": legacy.get("port").map(integer).transpose()?.unwrap_or(22),
        "username": field("username", "root"),
        "password": field("password", ""),
        "private_key": field("private_key", ""),
        "passphrase": field("passphrase", ""),
        "label": legacy["label"].as_str().filter(|s| !s.is_empty()).unwrap_or("VPS")
    })))
}

fn server_id(id: &str) -> Option<&'static str> {
    if id.ends_with("-relay") {
        Some("regional-relays")
    } else if id.starts_with("de-") {
        Some("de")
    } else if id.starts_with("ru-") {
        Some("ru")
    } else if id.contains("-de-") {
        Some("de")
    } else if id.contains("-us-") {
        Some("us")
    } else if id.starts_with("nl-") {
        Some("nl")
    } else {
        None
    }
}

fn read_private(path: &Path) -> io::Result<Value> {
    let meta = fs::metadata(path)?;
    if !meta.is_file() || meta.permissions().mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "secure config must be owner-only",
        ));
    }
    serde_json::from_slice(&fs::read(path)?).map_err(|_| invalid())
}

fn endpoint_config(node: &Value, public: bool) -> io::Result<Value> {
    let mut cfg = json!({"public_catalog":public || node["public_catalog"]==true,"subscription_pinned":node["subscription_pinned"]==true});
    for key in [
        "relay_entry",
        "public_key",
        "short_id",
        "flow",
        "sni",
        "fingerprint",
        "query",
    ] {
        if let Some(v) = node.get(key) {
            cfg[key] = v.clone();
        }
    }
    if let Some(exit) = node.get("exit_vps_id") {
        cfg["exit_vps_id"] = json!(exit
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(invalid)?);
    }
    Ok(cfg)
}

pub async fn sync_catalog_from_secure_config(
    pool: &PgPool,
    path: &Path,
    infra: &Value,
) -> io::Result<Value> {
    let path = fs::canonicalize(path)?;
    // Current installations may have a read-only config directory. Only
    // probe for migration here. A writer may replace the file while we wait.
    let probe = read_private(&path)?;
    let (mut cfg, _guard) = if legacy_entry(&probe)?.is_some() {
        let guard = private_json::lock(path.clone()).await?;
        (read_private(&path)?, Some(guard))
    } else {
        (probe, None)
    };
    let catalog: EndpointCatalog =
        serde_json::from_value(infra["catalog"].clone()).map_err(|_| invalid())?;
    let entry = legacy_entry(&cfg)?;
    // Subscription rendering needs the same defaults as loadSecureConfig.
    for (section, defaults) in [
        (
            "defaults",
            json!({
                "fingerprint": "firefox", "flow": "xtls-rprx-vision",
                "sni": "ya.ru", "domain_strategy": "IPIfNonMatch"
            }),
        ),
        (
            "happ",
            json!({"provider_code": infra["app"]["happProviderCode"].as_str().unwrap_or("")}),
        ),
    ] {
        let section = cfg
            .as_object_mut()
            .ok_or_else(invalid)?
            .entry(section)
            .or_insert_with(|| json!({}))
            .as_object_mut()
            .ok_or_else(invalid)?;
        for (key, value) in defaults.as_object().unwrap() {
            section.entry(key).or_insert_with(|| value.clone());
        }
    }
    let mut tx = pool.begin().await.map_err(io::Error::other)?;
    if let Some(servers) = cfg.get("server_configs") {
        for (id, config) in servers.as_object().ok_or_else(invalid)? {
            let roles: &[&str] = match id.as_str() {
                "regional-relays" | "ru" => &["entry", "relay"],
                "de" => &["exit", "direct"],
                _ => &["exit"],
            };
            sqlx::query(
                "insert into servers(id,label,roles,enabled,config,updated_at)
 values($1,$2,$3,true,$4::text::jsonb,now()) on conflict(id) do update set
 label=excluded.label,roles=excluded.roles,config=excluded.config,updated_at=now()",
            )
            .bind(id)
            .bind(id.to_uppercase())
            .bind(roles)
            .bind(config.to_string())
            .execute(&mut *tx)
            .await
            .map_err(io::Error::other)?;
        }
    }
    for (index, node) in cfg["nodes"]
        .as_array()
        .ok_or_else(invalid)?
        .iter()
        .enumerate()
    {
        let id = node["id"].as_str().ok_or_else(invalid)?;
        let label = node["label"]
            .as_str()
            .filter(|s| !s.is_empty())
            .unwrap_or(id);
        let profile = node["profiles"][0]
            .as_str()
            .filter(|s| !s.is_empty())
            .unwrap_or(id);
        let port = integer(&node["port"])?;
        if port <= 0 {
            return Err(invalid());
        }
        let enabled = match node.get("enabled") {
            None => true,
            Some(v) => v.as_bool().ok_or_else(invalid)?,
        } && !catalog.retired_endpoint_ids.iter().any(|s| s == id);
        let config = endpoint_config(node, catalog.is_user_facing(id))?;
        sqlx::query("insert into endpoints(id,label,kind,server_id,address,port,profile_id,enabled,sort_order,config,updated_at)
 values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::text::jsonb,now())
 on conflict(id) do update set label=excluded.label,kind=excluded.kind,server_id=excluded.server_id,
 address=excluded.address,port=excluded.port,profile_id=excluded.profile_id,enabled=excluded.enabled,
 sort_order=excluded.sort_order,config=excluded.config,updated_at=now()")
 .bind(id).bind(label).bind(node["kind"].as_str().unwrap_or("vless-reality")).bind(server_id(id))
 .bind(node["address"].as_str().ok_or_else(invalid)?).bind(port).bind(profile).bind(enabled).bind(index as i32)
 .bind(config.to_string()).execute(&mut *tx).await.map_err(io::Error::other)?;
    }
    sqlx::query("insert into client_profiles(client_id,endpoint_id)
 select vc.id,e.id from vpn_clients vc join accounts a on a.id=vc.account_id
 join endpoints e on (a.endpoint_scope='all' or coalesce((e.config->>'public_catalog')::boolean,false))
 where a.role='user' and a.enabled and vc.enabled and e.enabled
 on conflict(client_id,endpoint_id) do nothing").execute(&mut *tx).await.map_err(io::Error::other)?;
    if let Some(vps) = entry {
        cfg["vps_list"] = json!([vps]);
        private_json::atomic(&path, &cfg)?;
    }
    tx.commit().await.map_err(io::Error::other)?;
    Ok(cfg)
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn existing_fleet_wins() {
        let cfg = json!({"vps":{"host":"old"},"vps_list":[{"id":"z"},{"id":"a"}]});
        assert!(legacy_entry(&cfg).unwrap().is_none());
    }
    #[test]
    fn server_precedence() {
        for (id, server) in [
            ("de-relay", "regional-relays"),
            ("ru-de-a", "ru"),
            ("de-us-x", "de"),
            ("nl-us-a", "us"),
            ("nl-a", "nl"),
            ("x-de-y", "de"),
        ] {
            assert_eq!(server_id(id), Some(server));
        }
        assert_eq!(server_id("us-a"), None);
    }

    async fn fixture_pool() -> PgPool {
        let socket = std::env::var("BP_SYNC_SOCKET").unwrap();
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .connect_with(
                sqlx::postgres::PgConnectOptions::new()
                    .socket(&socket)
                    .database("postgres"),
            )
            .await
            .unwrap();
        sqlx::raw_sql("create temp table servers(id text primary key,label text,roles text[],enabled bool,config jsonb,updated_at timestamptz);
 create temp table endpoints(id text primary key,label text,kind text,server_id text references servers,address text,port int,profile_id text,enabled bool,sort_order int,config jsonb,updated_at timestamptz);
 create temp table accounts(id bigint,role text,enabled bool,endpoint_scope text);
 create temp table vpn_clients(id bigint,account_id bigint,enabled bool);
 create temp table client_profiles(client_id bigint,endpoint_id text references endpoints,primary key(client_id,endpoint_id));
 insert into accounts values(1,'user',true,'all'),(2,'user',true,'working'),(3,'admin',true,'all');
 insert into vpn_clients values(1,1,true),(2,2,true),(3,3,true),(4,1,false);
 insert into servers(id,enabled) values('de',false);
 insert into endpoints(id,label) values('de-z','old');
 insert into client_profiles values(1,'de-z');").execute(&pool).await.unwrap();
        pool
    }

    fn fixture() -> (tempfile::TempDir, std::path::PathBuf, Value) {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("secure.json");
        private_json::atomic(&target, &json!({"nodes":[],"vps":{"host":"old"}})).unwrap();
        (
            dir,
            target,
            json!({"catalog":{"endpointOrder":[],"retiredEndpointIds":[]}}),
        )
    }

    #[tokio::test]
    #[ignore = "requires a disposable PostgreSQL socket in BP_SYNC_SOCKET"]
    async fn migration_preserves_relative_link() {
        let pool = fixture_pool().await;
        let (dir, target, infra) = fixture();
        let link = dir.path().join("alias");
        std::os::unix::fs::symlink("secure.json", &link).unwrap();
        sync_catalog_from_secure_config(&pool, &link, &infra)
            .await
            .unwrap();
        assert_eq!(fs::read_link(link).unwrap(), Path::new("secure.json"));
        let doc: Value = serde_json::from_slice(&fs::read(target).unwrap()).unwrap();
        assert_eq!(doc["vps_list"][0]["host"], "old");
        assert!(dir.path().join("secure.json.lock").is_file());
    }

    #[tokio::test]
    #[ignore = "requires a disposable PostgreSQL socket in BP_SYNC_SOCKET"]
    async fn migration_waits_and_rereads_concurrent_edit() {
        let pool = fixture_pool().await;
        let (dir, target, infra) = fixture();
        let link = dir.path().join("alias");
        std::os::unix::fs::symlink("secure.json", &link).unwrap();
        let guard = fs::File::create(dir.path().join("secure.json.lock")).unwrap();
        assert!(std::process::Command::new("flock")
            .args(["-x", "0"])
            .stdin(guard.try_clone().unwrap())
            .status()
            .unwrap()
            .success());
        let sync = sync_catalog_from_secure_config(&pool, &link, &infra);
        tokio::pin!(sync);
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(250), &mut sync)
                .await
                .is_err()
        );
        private_json::atomic(
            &target,
            &json!({"nodes":[],"vps":{"host":"edited"},"extra":42}),
        )
        .unwrap();
        drop(guard);
        assert_eq!(sync.await.unwrap()["extra"], 42);
        let doc: Value = serde_json::from_slice(&fs::read(target).unwrap()).unwrap();
        assert_eq!(doc["vps_list"][0]["host"], "edited");
        assert_eq!(doc["extra"], 42);
    }

    #[tokio::test]
    #[ignore = "requires a disposable PostgreSQL socket in BP_SYNC_SOCKET"]
    async fn current_config_needs_no_writable_directory() {
        let pool = fixture_pool().await;
        let (dir, target, infra) = fixture();
        private_json::atomic(
            &target,
            &json!({"nodes":[],"vps_list":[{"host":"current"}]}),
        )
        .unwrap();
        let before = fs::read(&target).unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o500)).unwrap();
        let result = sync_catalog_from_secure_config(&pool, &target, &infra).await;
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(result.unwrap()["vps_list"][0]["host"], "current");
        assert_eq!(before, fs::read(target).unwrap());
        assert!(!dir.path().join("secure.json.lock").exists());
    }

    #[tokio::test]
    #[ignore = "requires a disposable PostgreSQL socket in BP_SYNC_SOCKET"]
    async fn restart_preserves_identity_order_credentials_and_scope() {
        let pool = fixture_pool().await;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("legacy.json");
        let cfg = json!({"vps":{"host":"A.Example","port":"2200","password":"fixture","private_key":"fake","passphrase":"test"},"extra":"keep","server_configs":{"de":{"a":1}},"nodes":[
 {"id":"de-z","address":"example.invalid","port":"443","profiles":["first","other"],"exit_vps_id":" z ","relay_entry":false,"subscription_pinned":true,"query":{"type":"grpc"}},
 {"id":"de-a","address":"localhost","port":444},
 {"id":"old","address":"localhost","port":445,"public_catalog":true}]});
        private_json::atomic(&path, &cfg).unwrap();
        let infra = json!({"catalog":{"endpointOrder":["de-z"],"retiredEndpointIds":["old"]}});
        let loaded = sync_catalog_from_secure_config(&pool, &path, &infra)
            .await
            .unwrap();
        assert_eq!(loaded["defaults"]["fingerprint"], "firefox");
        assert_eq!(loaded["happ"]["provider_code"], "");
        let first = std::fs::read(&path).unwrap();
        let doc: Value = serde_json::from_slice(&first).unwrap();
        assert_eq!(doc["extra"], "keep");
        assert_eq!(
            doc["vps_list"],
            json!([{"host":"A.Example","id":"a-example","port":2200,"username":"root","label":"VPS","password":"fixture","private_key":"fake","passphrase":"test"}])
        );
        sync_catalog_from_secure_config(&pool, &path, &infra)
            .await
            .unwrap();
        assert_eq!(first, std::fs::read(&path).unwrap());
        std::fs::remove_file(path).unwrap();
        let rows: Vec<(String, String, bool)> =
            sqlx::query_as("select id,profile_id,enabled from endpoints order by sort_order")
                .fetch_all(&pool)
                .await
                .unwrap();
        assert_eq!(
            rows,
            vec![
                ("de-z".into(), "first".into(), true),
                ("de-a".into(), "de-a".into(), true),
                ("old".into(), "old".into(), false)
            ]
        );
        let assigned: Vec<(i64, String)> =
            sqlx::query_as("select * from client_profiles order by 1,2")
                .fetch_all(&pool)
                .await
                .unwrap();
        assert_eq!(
            assigned,
            vec![(1, "de-a".into()), (1, "de-z".into()), (2, "de-z".into())]
        );
        assert!(sqlx::query_scalar::<_,bool>(r#"select not s.enabled and s.roles=array['exit','direct'] and e.label=e.id and e.port=443 and e.config='{"exit_vps_id":"z","relay_entry":false,"public_catalog":true,"subscription_pinned":true,"query":{"type":"grpc"}}'::jsonb from servers s join endpoints e on s.id=e.server_id where e.id='de-z'"#).fetch_one(&pool).await.unwrap());
    }
}

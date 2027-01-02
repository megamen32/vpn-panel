#[cfg(all(test, feature = "subscription-pg-sqlx"))]
#[test]
fn relay_parity() {
    let cases: V = serde_json::from_str(include_str!("../xray_generate/parity.json")).unwrap();
    for f in &cases.as_array().unwrap()[2..] {
        assert_eq!(
            render(&f["secure"], f["id"].as_str().unwrap(), &f["clients"]).unwrap(),
            f["config"]
        );
    }
}
#[cfg(not(feature = "subscription-pg-sqlx"))]
fn main() {
    eprintln!("bp-relays requires subscription-pg-sqlx");
    std::process::exit(2)
}

#[cfg(feature = "subscription-pg-sqlx")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    ops::run()
}

#[cfg(feature = "subscription-pg-sqlx")]
#[path = "../xray_generate/relay.rs"]
mod relay;
#[cfg(feature = "subscription-pg-sqlx")]
use ops::*;
#[cfg(feature = "subscription-pg-sqlx")]
mod ops {
    pub(super) use serde_json::{json, Value as V};
    use sqlx::{Connection, PgConnection};
    use std::{
        env, fs,
        io::Write,
        os::unix::fs::{MetadataExt, PermissionsExt},
        path::Path,
    };
    type Res<T> = Result<T, Box<dyn std::error::Error>>;

    // The shared relay module expects these parent helpers from the HTTP binary.
    pub(super) fn s<'a>(v: &'a V, k: &str, default: &'a str) -> &'a str {
        v[k].as_str().filter(|x| !x.is_empty()).unwrap_or(default)
    }
    pub(super) fn num(v: &V, k: &str, default: i64) -> V {
        match &v[k] {
            V::Number(n) if n.as_i64() != Some(0) => json!(n),
            V::String(x) if !x.is_empty() => json!(x.trim().parse::<i64>().ok()),
            _ => json!(default),
        }
    }
    fn overlay(mut base: V, patch: V) -> V {
        if let V::Object(fields) = patch {
            for (k, v) in fields {
                base[k] = v;
            }
        }
        base
    }
    pub(super) fn merged(cfg: &V, id: &str) -> V {
        overlay(overlay(json!({}), cfg["ru"].clone()), cfg[id].clone())
    }
    pub(super) fn reality(c: &V, d: &V, tag: &str, port: V, rows: &V, extra: &V) -> V {
        let users:Vec<_>=rows.as_array().into_iter().flatten().chain(std::iter::once(extra).filter(|x|!s(x,"id","").is_empty()&&!rows.as_array().into_iter().flatten().any(|r|r["id"]==x["id"]))).map(|r|json!({"id":r["id"],"email":s(r,"email",s(r,"id","")),"flow":s(r,"flow",s(d,"flow",""))})).collect();
        let names = c
            .get("server_names")
            .filter(|x| !x.is_null())
            .cloned()
            .unwrap_or_else(|| json!([d["sni"]]));
        json!({"tag":tag,"port":port,"protocol":"vless","settings":{"clients":users,"decryption":"none"},
 "streamSettings":{"network":"tcp","security":"reality","realitySettings":{"show":false,"dest":s(c,"dest","127.0.0.1:8443"),"xver":num(c,"xver",0),"serverNames":names,"privateKey":s(c,"private_key",""),"shortIds":c["short_ids"].as_array().cloned().unwrap_or_default()}},
 "sniffing":{"enabled":true,"destOverride":["http","tls","quic"],"routeOnly":false}})
    }
    pub(super) fn render(cfg: &V, id: &str, rows: &V) -> Result<V, String> {
        match id {
            "ru" => super::relay::generate(cfg, "ru-smart", rows),
            "ru-smart" | "ru-full" | "ru-combined" | "regional-relays" => {
                super::relay::generate(cfg, id, rows)
            }
            _ => Err("unknown relay server".into()),
        }
    }

    const OLD: [&str; 4] = [
        "ru-smart-relay",
        "ru-full-relay",
        "us-full-relay",
        "de-cdn-xhttp",
    ];
    fn field<'a>(node: &'a V, key: &str) -> Res<&'a str> {
        node[key]
            .as_str()
            .filter(|x| !x.trim().is_empty())
            .ok_or_else(|| format!("missing {key}").into())
    }
    fn transform(raw: &V, infra: &V) -> Res<(V, Vec<String>)> {
        let site = &infra["regionalRelays"];
        let address = field(site, "address")?;
        let cdn_zone = field(site, "cdnZone")?;
        let us_host = infra["vpsRegistry"]
            .as_array()
            .and_then(|all| all.iter().find(|vps| vps["id"] == "vusa"))
            .ok_or("missing the US exit in vpsRegistry")?;
        let us_host = field(us_host, "domain")?;
        let nodes = raw["nodes"].as_array().ok_or("missing nodes")?;
        let mut seen = std::collections::HashSet::new();
        for n in nodes {
            if !seen.insert(field(n, "id")?) {
                return Err("duplicate node".into());
            }
        }
        let get = |id: &str| {
            nodes
                .iter()
                .find(|n| n["id"] == id)
                .ok_or_else(|| format!("missing {id}"))
        };
        let smart = get("ru-smart-relay").or_else(|_| get("smart-de-relay"))?;
        let reality = get("us-reality")?;
        let servers = &raw["server_configs"];
        let legacy = servers
            .get("ru-combined")
            .or_else(|| servers.get("ru"))
            .filter(|v| v.is_object())
            .ok_or("missing relay config")?;
        let mut names = Vec::new();
        if let Some(list) = legacy.get("server_names") {
            for n in list.as_array().ok_or("invalid server names")? {
                let name = n.as_str().ok_or("invalid server name")?;
                if !names.contains(&name) {
                    names.push(name)
                }
            }
        }
        let mut relays = vec![];
        for (id, label) in [
            ("smart-de-relay", "Smart DE"),
            ("full-de-relay", "Full DE"),
            ("smart-us-relay", "Smart US"),
            ("full-us-relay", "Full US"),
            ("fi-helsinki-relay", "Finland Helsinki"),
        ] {
            let sni = field(&site["names"], id)?;
            if !names.contains(&sni) {
                names.push(sni)
            }
            let mut node = overlay(
                smart.clone(),
                json!({"id":id,"label":label,"profiles":[id],"address":address,"port":443,"enabled":true,"sni":sni,"server_names":[sni],"fingerprint":"chrome"}),
            );
            if id == "fi-helsinki-relay" {
                node["public_catalog"] = json!(true);
                node["server_names"] = json!([sni, field(site, "finlandExtraName")?])
            }
            relays.push(node);
        }
        for i in 0..4 {
            let base = &relays[i];
            let id = format!("{}-mobile", field(base, "id")?);
            relays.push(overlay(base.clone(),json!({"id":id,"profiles":[id],"fingerprint":"safari","label":format!("{} (4G)",field(base,"label")?)})));
        }
        let mut us = vec![overlay(
            reality.clone(),
            json!({"label":"US Reality 443","address":us_host,"port":443,"profiles":["us-reality"],"sni":"www.google.com","enabled":true}),
        )];
        for (suffix, label, kind, path) in [
            ("xhttp", "US XHTTP 443", "xhttp", "/xhttp"),
            ("xhttp-h2-443", "US XHTTP H2 443", "xhttp", "/xhttp-h2-443"),
            ("httpupgrade", "US HTTPUpgrade 443", "httpupgrade", "/hup"),
            ("direct-ws", "US Direct WS 443", "ws", "/direct-ws"),
            ("grpc", "US gRPC 443", "grpc", "/grpc"),
            ("cdn", "US CDN fallback", "ws", "/cdn-ws"),
            ("cdn2", "US CDN2 fallback", "ws", "/cdn2-ws"),
            ("xhttp-h2", "US XHTTP H2", "xhttp", "/xhttp-h2"),
        ] {
            let id = format!("us-{suffix}");
            let cdn = suffix.starts_with("cdn");
            let h2 = suffix.starts_with("xhttp-h2");
            let addr = if cdn {
                format!("{id}.{cdn_zone}")
            } else {
                us_host.into()
            };
            let mut q = json!({"security":"tls","type":kind,"host":addr,"sni":us_host,"fp":if cdn{"ios"}else{"chrome"}});
            q[if kind == "grpc" {
                "serviceName"
            } else {
                "path"
            }] = json!(path);
            if kind == "ws" {
                q["alpn"] = json!("http/1.1")
            } else if h2 {
                q = overlay(q, json!({"mode":"stream-up","h2":"true","alpn":"h2"}))
            } else if kind == "xhttp" {
                q["mode"] = json!("auto")
            }
            let template = get(&format!("de-{}", if h2 { "xhttp" } else { suffix }))?;
            let mut node = overlay(
                template.clone(),
                json!({"id":id,"label":label,"profiles":[id],"address":addr,"port":if suffix=="xhttp-h2"{28443}else{443},"enabled":true,"query":q}),
            );
            if h2 {
                node["kind"] = json!("vless-xhttp")
            }
            us.push(node);
        }
        let ids: Vec<String> = relays
            .iter()
            .chain(&us)
            .map(|n| n["id"].as_str().unwrap().to_owned())
            .collect();
        let pos = nodes
            .iter()
            .position(|n| {
                OLD[..3].contains(&s(n, "id", ""))
                    || relays
                        .iter()
                        .any(|r| r["id"] == n["id"] && r["id"] != "fi-helsinki-relay")
            })
            .unwrap_or(0);
        let mut kept: Vec<_> = nodes
            .iter()
            .filter(|n| !OLD.contains(&s(n, "id", "")) && !ids.iter().any(|id| n["id"] == *id))
            .cloned()
            .collect();
        let at = pos.min(kept.len());
        kept.splice(at..at, relays);
        kept.extend(us);
        let mut cfg = raw.clone();
        cfg["nodes"] = V::Array(kept);
        cfg["server_configs"]["regional-relays"] = overlay(
            overlay(legacy.clone(), servers["regional-relays"].clone()),
            json!({
 "smart_de_listen_port":23445,"full_de_listen_port":23444,"smart_us_listen_port":23447,"full_us_listen_port":23446,"fi_listen_port":23448,
 "de_reality_port":443,"de_ws_path":"/direct-ws","us_address":us_host,"us_reality_port":443,"us_sni":"www.google.com","us_public_key":field(reality,"public_key")?,"us_short_id":field(reality,"short_id")?,
 "us_xhttp_path":"/xhttp","us_xhttp_h2_443_path":"/xhttp-h2-443","us_hup_path":"/hup","us_ws_path":"/direct-ws","us_grpc_path":"/grpc","us_cdn_address":format!("us-cdn.{cdn_zone}"),"us_cdn_path":"/cdn-ws","us_cdn2_address":format!("us-cdn2.{cdn_zone}"),"us_cdn2_path":"/cdn2-ws","us_xhttp_h2_port":28443,"us_xhttp_h2_path":"/xhttp-h2","server_names":names}),
        );
        Ok((cfg, ids))
    }
    fn port(n: &V) -> Res<i32> {
        let p = n["port"]
            .as_str()
            .map(str::parse::<u16>)
            .transpose()?
            .or_else(|| n["port"].as_u64()?.try_into().ok())
            .filter(|p| *p > 0)
            .ok_or("invalid port")?;
        Ok(p.into())
    }
    fn validate(cfg: &V) -> Res<()> {
        let servers = cfg["server_configs"]
            .as_object()
            .filter(|map| map.values().all(V::is_object))
            .ok_or("invalid server configs")?;
        for server in servers.values() {
            if let Some(pins) = server.get("relay_exit_pins") {
                bez_panel_server::relay_policy::validate_pin_map(pins)?;
            }
        }
        for n in cfg["nodes"].as_array().ok_or("missing nodes")? {
            field(n, "id")?;
            field(n, "address")?;
            port(n)?;
            if n.get("exit_vps_id").is_some() {
                field(n, "exit_vps_id")?;
            }
            if [
                "enabled",
                "subscription_pinned",
                "relay_entry",
                "public_catalog",
            ]
            .iter()
            .any(|k| n.get(k).is_some_and(|v| !v.is_boolean()))
                || [
                    "label",
                    "kind",
                    "flow",
                    "sni",
                    "fingerprint",
                    "public_key",
                    "short_id",
                ]
                .iter()
                .any(|k| n.get(k).is_some_and(|v| !v.is_string()))
                || n.get("profiles")
                    .is_some_and(|v| !v.as_array().is_some_and(|a| a.iter().all(V::is_string)))
                || n.get("query")
                    .is_some_and(|v| !v.as_object().is_some_and(|a| a.values().all(V::is_string)))
            {
                return Err("invalid node fields".into());
            }
        }
        Ok(())
    }
    fn server(id: &str) -> Option<&'static str> {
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

    // Startup sync commits independently; migration needs catalog and assignments in one transaction.
    async fn catalog(db: &mut PgConnection, cfg: &V, infra: &V, ids: &[String]) -> Res<()> {
        let policy: bez_platform::model::infrastructure::EndpointCatalog =
            serde_json::from_value(infra["catalog"].clone())?;
        for (id, c) in cfg["server_configs"].as_object().ok_or("missing servers")? {
            let roles: &[&str] = match id.as_str() {
                "regional-relays" | "ru" => &["entry", "relay"],
                "de" => &["exit", "direct"],
                _ => &["exit"],
            };
            sqlx::query("insert into servers(id,label,roles,enabled,config,updated_at) values($1,$2,$3,true,$4,now()) on conflict(id) do update set label=excluded.label,roles=excluded.roles,config=excluded.config,updated_at=now() where (servers.label,servers.roles,servers.config) is distinct from (excluded.label,excluded.roles,excluded.config)").bind(id).bind(id.to_uppercase()).bind(roles).bind(c).execute(&mut *db).await?;
        }
        for (i, n) in cfg["nodes"].as_array().unwrap().iter().enumerate() {
            let id = field(n, "id")?;
            let mut conf = json!({"public_catalog":policy.is_user_facing(id)||n["public_catalog"]==true,"subscription_pinned":n["subscription_pinned"]==true});
            for k in [
                "relay_entry",
                "public_key",
                "short_id",
                "flow",
                "sni",
                "fingerprint",
                "query",
            ] {
                if let Some(v) = n.get(k) {
                    conf[k] = v.clone()
                }
            }
            if let Some(exit) = n["exit_vps_id"].as_str() {
                conf["exit_vps_id"] = json!(exit.trim())
            }
            sqlx::query("insert into endpoints(id,label,kind,server_id,address,port,profile_id,enabled,sort_order,config,updated_at)
 values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,now()) on conflict(id) do update set label=excluded.label,kind=excluded.kind,server_id=excluded.server_id,address=excluded.address,port=excluded.port,profile_id=excluded.profile_id,enabled=excluded.enabled,sort_order=excluded.sort_order,config=excluded.config,updated_at=now()
 where (endpoints.label,endpoints.kind,endpoints.server_id,endpoints.address,endpoints.port,endpoints.profile_id,endpoints.enabled,endpoints.sort_order,endpoints.config) is distinct from (excluded.label,excluded.kind,excluded.server_id,excluded.address,excluded.port,excluded.profile_id,excluded.enabled,excluded.sort_order,excluded.config)")
 .bind(id).bind(s(n,"label",id)).bind(s(n,"kind","vless-reality")).bind(server(id)).bind(field(n,"address")?).bind(port(n)?).bind(n["profiles"][0].as_str().unwrap_or(id)).bind(n["enabled"]!=false&&!policy.retired_endpoint_ids.iter().any(|x|x==id)).bind(i as i32).bind(conf).execute(&mut *db).await?;
        }
        sqlx::query("delete from client_profiles where endpoint_id=any($1)")
            .bind(&OLD[..])
            .execute(&mut *db)
            .await?;
        sqlx::query("delete from endpoints where id=any($1)")
            .bind(&OLD[..])
            .execute(&mut *db)
            .await?;
        sqlx::query("insert into client_profiles(client_id,endpoint_id) select vc.id,e.id from vpn_clients vc join accounts a on a.id=vc.account_id join endpoints e on (e.id=any($1) or (e.enabled and (a.endpoint_scope='all' or (e.config->>'public_catalog')::boolean))) where a.role='user' and a.enabled and vc.enabled on conflict do nothing").bind(ids).execute(db).await?;
        Ok(())
    }
    fn stage(
        path: &Path,
        bytes: &[u8],
        meta: Option<&fs::Metadata>,
    ) -> Res<tempfile::NamedTempFile> {
        let mut tmp = tempfile::Builder::new()
            .suffix(".json")
            .tempfile_in(path.parent().ok_or("invalid target")?)?;
        tmp.write_all(bytes)?;
        if let Some(m) = meta {
            std::os::unix::fs::fchown(tmp.as_file(), Some(m.uid()), Some(m.gid()))?;
        }
        tmp.as_file().set_permissions(fs::Permissions::from_mode(
            meta.map_or(0o600, |m| m.mode() & 0o777),
        ))?;
        tmp.as_file().sync_all()?;
        Ok(tmp)
    }
    fn encode(cfg: &V) -> Res<Vec<u8>> {
        let mut b = serde_json::to_vec_pretty(cfg)?;
        b.push(b'\n');
        Ok(b)
    }
    async fn connect() -> Res<PgConnection> {
        Ok(PgConnection::connect(&env::var("DATABASE_URL")?).await?)
    }
    async fn migrate(path: &Path, raw: &V, bytes: &[u8], meta: &fs::Metadata, dry: bool) -> Res<V> {
        let infra: V = serde_json::from_slice(&fs::read(bez_panel_server::operator::path())?)?;
        let (cfg, ids) = transform(raw, &infra)?;
        validate(&cfg)?;
        let mut report = json!({"relayIds":&ids[..4],"mobileRelayIds":&ids[5..9],"nodeCount":cfg["nodes"].as_array().unwrap().len()});
        if dry {
            report["dryRun"] = json!(true);
            return Ok(report);
        }
        if path.is_symlink() {
            return Err("linked secure config".into());
        }
        let _lock = bez_panel_server::private_json::lock(path.into()).await?;
        if fs::read(path)? != bytes || fs::symlink_metadata(path)?.ino() != meta.ino() {
            return Err("config changed".into());
        }
        let mut db = connect().await?;
        let mut tx = db.begin().await?;
        catalog(&mut tx, &cfg, &infra, &ids).await?;
        if raw == &cfg {
            tx.commit().await?;
            report["backupPath"] = V::Null;
            return Ok(report);
        }
        let pending = stage(path, &encode(&cfg)?, Some(meta))?;
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let mut backup = path.as_os_str().to_owned();
        backup.push(format!(".bak_{stamp}"));
        stage(path, bytes, Some(meta))?.persist_noclobber(&backup)?;
        pending.persist(path)?;
        if let Err(e) = tx.commit().await {
            fs::rename(&backup, path)?;
            return Err(e.into());
        }
        report["backupPath"] = json!(backup.to_string_lossy());
        Ok(report)
    }
    async fn relay_defaults(cfg: &V) -> Res<V> {
        let mut cfg = cfg.clone();
        cfg["defaults"] = overlay(
            json!({"fingerprint":"firefox","flow":"xtls-rprx-vision","sni":"ya.ru","domain_strategy":"IPIfNonMatch"}),
            cfg["defaults"].clone(),
        );
        let infra = bez_panel_server::operator::load()
            .await?
            .unwrap_or_default();
        for (key, value) in bez_panel_server::operator::exits(&infra) {
            if cfg["defaults"][key].is_null() {
                cfg["defaults"][key] = value;
            }
        }
        Ok(cfg)
    }

    fn pinned(cfg: &V, id: &str, plan: V) -> Res<V> {
        let pin_id = if id == "ru" { "ru-smart" } else { id };
        let merged = merged(&cfg["server_configs"], pin_id);
        Ok(bez_panel_server::relay_policy::pin_exits(
            plan,
            &merged["relay_exit_pins"],
        )?)
    }

    async fn preflight(cfg: &V, id: &str) -> Res<V> {
        let cfg = relay_defaults(cfg).await?;
        let plan = pinned(&cfg, id, render(&cfg, id, &json!({}))?)?;
        Ok(
            json!({"serverId":id,"approvedTransports":plan["outbounds"].as_array().unwrap().len()-1}),
        )
    }

    async fn stage_relay_pins(cfg: &V, reviewed: &Path, output: &Path, id: &str) -> Res<V> {
        let meta = fs::symlink_metadata(reviewed)?;
        if !meta.is_file() || meta.mode() & 0o077 != 0 {
            return Err("reviewed exit pins must be an owner-only regular file".into());
        }
        let pins = serde_json::from_slice(&fs::read(reviewed)?)?;
        let candidate = bez_panel_server::relay_policy::stage_relay_pins(cfg, id, &pins)?;
        validate(&candidate)?;
        let report = preflight(&candidate, id).await?;
        stage(output, &encode(&candidate)?, None)?.persist_noclobber(output)?;
        Ok(report)
    }

    async fn write(cfg: &V, path: &Path, out: &Path, id: &str) -> Res<V> {
        if out == path
            || out.is_symlink()
            || out.exists() && fs::canonicalize(path)? == fs::canonicalize(out)?
        {
            return Err("invalid output path".into());
        }
        let cfg = relay_defaults(cfg).await?;
        let mut rows = json!({});
        let plan = pinned(&cfg, id, render(&cfg, id, &rows)?)?;
        let mut db = connect().await?;
        for ib in plan["inbounds"].as_array().unwrap() {
            let tag = field(ib, "tag")?;
            rows[tag]=V::Array(sqlx::query_scalar("select json_build_object('id',vc.xray_uuid::text,'email',a.login) from client_profiles cp join vpn_clients vc on vc.id=cp.client_id join accounts a on a.id=vc.account_id where cp.endpoint_id=$1 and vc.enabled and a.enabled order by a.login").bind(tag).fetch_all(&mut db).await?);
        }
        let config = pinned(&cfg, id, render(&cfg, id, &rows)?)?;
        let bytes = encode(&config)?;
        fs::create_dir_all(out.parent().ok_or("invalid output")?)?;
        let tmp = stage(out, &bytes, None)?;
        if !std::process::Command::new("xray")
            .args(["run", "-test", "-config"])
            .arg(tmp.path())
            .output()?
            .status
            .success()
        {
            return Err("Xray rejected generated config".into());
        }
        if fs::read(out).ok().as_deref() != Some(&bytes)
            || fs::metadata(out)?.mode() & 0o777 != 0o600
        {
            tmp.persist(out)?;
        }
        let inbounds:Vec<_>=config["inbounds"].as_array().unwrap().iter().map(|ib|json!({"tag":ib["tag"],"port":ib["port"],"clients":ib["settings"]["clients"].as_array().unwrap().len()})).collect();
        Ok(json!({"output":out,"serverId":id,"inbounds":inbounds}))
    }
    #[tokio::main(flavor = "current_thread")]
    pub async fn run() -> Res<()> {
        let args: Vec<_> = env::args().skip(1).collect();
        if let [cmd, input, output] = args.as_slice() {
            if cmd == "render:vps-lane" {
                let input = Path::new(input);
                let output = Path::new(output);
                let meta = fs::symlink_metadata(input)?;
                if !meta.is_file() || meta.mode() & 0o077 != 0 {
                    return Err("lane inputs must be an owner-only regular file".into());
                }
                let bundle: V = serde_json::from_slice(&fs::read(input)?)?;
                let candidate = bez_panel_server::relay_policy::lane(
                    &bundle["inbound"],
                    &bundle["exit"],
                    &bundle["targets"],
                    &bundle["pins"],
                )?;
                stage(output, &encode(&candidate)?, None)?.persist_noclobber(output)?;
                println!("Staged lane config; no services changed");
                return Ok(());
            }
        }
        let path = env::var_os("VPN_PANEL_SECURE_CONFIG")
            .unwrap_or_else(|| "/etc/vpn-panel/secure.json".into());
        let path = Path::new(&path);
        let meta = fs::metadata(path)?;
        if !meta.is_file() || meta.mode() & 0o077 != 0 {
            return Err("secure config must be owner-only".into());
        }
        let bytes = fs::read(path)?;
        let cfg: V = serde_json::from_slice(&bytes)?;
        validate(&cfg)?;
        let report=match args.as_slice(){
 [cmd,reviewed,output,id] if cmd=="stage:relay-exit-pins"=>stage_relay_pins(&cfg,Path::new(reviewed),Path::new(output),id).await?,
 [cmd,rest @ ..] if cmd=="check:xray-relay-config"&&rest.len()<=1=>preflight(&cfg,rest.first().map(String::as_str).unwrap_or("regional-relays")).await?,
 [cmd,rest @ ..] if cmd=="write:xray-relay-config"&&rest.len()<=2=>write(&cfg,path,Path::new(rest.first().map(String::as_str).unwrap_or("/etc/vpn-panel/xray-relay/config.json")),rest.get(1).map(String::as_str).unwrap_or("ru-combined")).await?,
 [cmd,rest @ ..] if cmd=="migrate:regional-relays"&&(rest.is_empty()||rest==["--dry-run"])=>migrate(path,&cfg,&bytes,&meta,!rest.is_empty()).await?,
 _=>return Err("usage: bp-relays write:xray-relay-config [output [serverId]] | check:xray-relay-config [serverId] | stage:relay-exit-pins REVIEWED_MAP NEW_SECURE_FILE serverId | migrate:regional-relays [--dry-run] | render:vps-lane INPUT NEW_OUTPUT".into())};
        println!("{}", serde_json::to_string_pretty(&report)?);
        Ok(())
    }
}

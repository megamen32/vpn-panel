//! Admin Xray generation for direct servers and regional relays.
use serde_json::{json, Value as V};
#[path = "xray_generate/relay.rs"]
mod relay;

fn s<'a>(v: &'a V, k: &str, fallback: &'a str) -> &'a str {
    v[k].as_str().filter(|x| !x.is_empty()).unwrap_or(fallback)
}
fn num(v: &V, k: &str, default: i64) -> V {
    match &v[k] {
        V::Number(n) if n.as_i64() != Some(0) => json!(n),
        V::String(x) if !x.is_empty() => json!(x.trim().parse::<i64>().ok()),
        _ => json!(default),
    }
}
fn merged(v: &V, id: &str) -> V {
    let mut base = v["ru"].as_object().cloned().unwrap_or_default();
    if let Some(extra) = v[id].as_object() {
        base.extend(extra.clone())
    }
    V::Object(base)
}
fn clients(rows: &V, extra: &V, flow: Option<&str>) -> Vec<V> {
    rows.as_array()
        .into_iter()
        .flatten()
        .chain(std::iter::once(extra).filter(|x| {
            !s(x, "id", "").is_empty()
                && !rows
                    .as_array()
                    .into_iter()
                    .flatten()
                    .any(|r| r["id"] == x["id"])
        }))
        .map(|r| {
            let mut user = json!({"id":r["id"],"email":s(r,"email",s(r,"id",""))});
            if let Some(f) = flow {
                user["flow"] = json!(s(r, "flow", f))
            }
            user
        })
        .collect()
}
fn inbound(tag: &str, listen: Option<&str>, port: V, users: Vec<V>, stream: V) -> V {
    let mut ib = json!({"tag":tag});
    if let Some(addr) = listen {
        ib["listen"] = json!(addr)
    }
    ib["port"] = port;
    ib["protocol"] = json!("vless");
    ib["settings"] = json!({"clients":users,"decryption":"none"});
    ib["streamSettings"] = stream;
    ib["sniffing"] = json!({"enabled":true,"destOverride":["http","tls","quic"],"routeOnly":false});
    ib
}
fn reality(c: &V, d: &V, tag: &str, port: V, rows: &V, extra: &V) -> V {
    let us = tag == "us-reality";
    let names = c
        .get("server_names")
        .filter(|x| !x.is_null())
        .cloned()
        .unwrap_or_else(|| {
            if us {
                json!(["www.google.com", "google.com"])
            } else {
                json!([d["sni"]])
            }
        });
    let stream = json!({"network":"tcp","security":"reality","realitySettings":{"show":false,"dest":s(c,"dest",if us{"www.google.com:443"}else{"127.0.0.1:8443"}),"xver":num(c,"xver",0),"serverNames":names,"privateKey":s(c,"private_key",""),"shortIds":c["short_ids"].as_array().cloned().unwrap_or_default()}});
    inbound(
        tag,
        us.then(|| s(c, "listen_address", "127.0.0.1")),
        port,
        clients(rows, extra, Some(s(d, "flow", ""))),
        stream,
    )
}
fn relay_user(c: &V, d: &V) -> V {
    let user = &c["relay_client"];
    json!({"id":s(user,"id",s(c,"relay_uuid","")),"email":s(user,"email","ru-relay"),"flow":s(user,"flow",s(c,"relay_flow",s(d,"flow","")))})
}
fn transport(c: &V, d: &V, node: &V, kind: &str, us: bool, users: Vec<V>) -> V {
    let (network, path, port) = match kind {
        "xhttp" => ("xhttp", "/xhttp", 20080),
        "cdn" => ("ws", "/cdn-ws", 20081),
        "cdn2" => ("ws", "/cdn2-ws", 20084),
        "grpc" => ("grpc", "/grpc", 20082),
        "httpupgrade" => ("httpupgrade", "/hup", 20083),
        "direct-ws" => ("ws", "/direct-ws", 20085),
        _ => ("xhttp", "/xhttp-h2", 28443),
    };
    let h2 = kind == "xhttp-h2";
    let host = &node["address"];
    let path = s(
        &node["query"],
        if network == "grpc" {
            "serviceName"
        } else {
            "path"
        },
        path,
    );
    let mut stream = json!({"network":network,"security":"none"});
    if h2 {
        let host = s(d, if us { "us_host" } else { "de_host" }, "");
        let dir = format!("/etc/letsencrypt/live/{host}");
        stream["security"] = json!("tls");
        stream["tlsSettings"] = json!({"certificates":[{"certificateFile":s(c,"xhttp_h2_cert",&format!("{dir}/fullchain.pem")),"keyFile":s(c,"xhttp_h2_key",&format!("{dir}/privkey.pem"))}],"alpn":["h2","http/1.1"]});
    }
    if matches!(network, "ws" | "xhttp") {
        stream["sockopt"] = json!({"trustedXForwardedFor":[if h2{"\0"}else{"X-Forwarded-For"}]})
    }
    stream[format!("{network}Settings")] = match network {
        "grpc" => json!({"serviceName":path,"multiMode":true}),
        "ws" => json!({"path":path,"host":host}),
        "xhttp" if h2 => json!({"host":host,"path":path,"mode":"stream-up","h2":true}),
        "xhttp" => json!({"host":host,"path":path,"mode":"auto"}),
        _ => json!({"host":host,"path":path}),
    };
    inbound(
        s(node, "id", ""),
        Some(if h2 { "0.0.0.0" } else { "127.0.0.1" }),
        num(c, &format!("{}_listen_port", kind.replace('-', "_")), port),
        users,
        stream,
    )
}
fn generate(secure: &V, id: &str, rows: &V) -> Result<V, String> {
    render(secure, id, rows).and_then(relay::complete)
}
fn render(secure: &V, id: &str, rows: &V) -> Result<V, String> {
    let configs = &secure["server_configs"];
    let d = &secure["defaults"];
    let c = &configs[id];
    let us = match id {
        "de" => false,
        "us" => true,
        "ru" | "ru-smart" | "ru-full" | "ru-combined" | "regional-relays" => {
            return relay::generate(secure, if id == "ru" { "ru-smart" } else { id }, rows)
        }
        _ => return Err(format!("unknown server config: {id}")),
    };
    let relay = relay_user(c, d);
    let extra = if us && relay["id"] == "" {
        relay_user(&merged(configs, "ru-combined"), d)
    } else {
        relay
    };
    let order: &[&str] = if us {
        &[
            "reality",
            "cdn",
            "httpupgrade",
            "cdn2",
            "direct-ws",
            "xhttp-h2",
            "api",
        ]
    } else {
        &[
            "reality",
            "xhttp",
            "cdn",
            "cdn2",
            "grpc",
            "httpupgrade",
            "api",
            "direct-ws",
            "xhttp-h2",
        ]
    };
    let ib:Vec<_>=order.iter().filter_map(|&kind|{
 if kind=="api"{return Some(json!({"tag":"api","listen":"127.0.0.1","port":num(c,"api_port",10085),"protocol":"dokodemo-door","settings":{"address":""}}))}
 let tag=format!("{id}-{kind}");
 let node=secure["nodes"].as_array().into_iter().flatten().find(|n|n["id"]==tag&&n["enabled"]==true);
 let group=&rows[if us{"all"}else if kind=="reality"{"de-direct"}else{&tag}];
 if kind=="reality"{return (!us||node.is_some()).then(||reality(c,d,&tag,num(c,"listen_port",23443),group,&extra))}
 Some(transport(c,d,node?,kind,us,clients(group,&extra,None)))
 }).collect();
    let log = if us {
        json!({"access":"none","error":"none","loglevel":"none","dnsLog":false})
    } else {
        json!({"loglevel":"warning"})
    };
    Ok(
        json!({"log":log,"inbounds":ib,"outbounds":[{"tag":"direct","protocol":"freedom"},{"tag":"block","protocol":"blackhole"}],"api":{"services":["HandlerService","StatsService"],"tag":"api"},"stats":{},"policy":{"levels":{"0":{"statsUserUplink":true,"statsUserDownlink":true,"statsUserOnline":true}},"system":{"statsInboundUplink":true,"statsInboundDownlink":true,"statsOutboundUplink":true,"statsOutboundDownlink":true}},"routing":{"rules":[{"type":"field","inboundTag":["api"],"outboundTag":"api"}]}}),
    )
}
use super::{
    engine_control, get, post, vps_io, IntoResponse, Json, Response, Router, State, StatusCode,
    Store,
};
use axum::extract::{Path, Query};
use std::collections::HashMap;

pub(super) fn routes() -> Router<Store> {
    Router::new()
        .route("/api/admin/xray-config/:serverId", get(config))
        .route("/api/admin/vps/xray/preview-config", get(preview))
        .route("/api/admin/vps/deploy-server", post(deploy))
}

pub(super) async fn secure() -> Result<V, String> {
    let mut cfg = vps_io::read_config(&vps_io::config_path())
        .await
        .map_err(|e| format!("Error: {e}"))?;
    let path = bez_panel_server::operator::path();
    let inventory: V = serde_json::from_slice(
        &tokio::fs::read(path)
            .await
            .map_err(|e| format!("Error: {e}"))?,
    )
    .map_err(|e| format!("Error: {e}"))?;
    let retired = inventory["catalog"]["retiredEndpointIds"]
        .as_array()
        .ok_or("Error: invalid infrastructure config")?;
    for node in cfg["nodes"].as_array_mut().ok_or("Error: invalid nodes")? {
        node["enabled"] = json!(node["enabled"] != false && !retired.contains(&node["id"]));
        if let Some(port) = node["port"].as_str() {
            node["port"] = json!(port.parse::<u16>().ok())
        }
    }
    for (key, value) in [
        ("sni", "ya.ru"),
        ("fingerprint", "firefox"),
        ("flow", "xtls-rprx-vision"),
        ("domain_strategy", "IPIfNonMatch"),
    ] {
        if cfg["defaults"][key].is_null() {
            cfg["defaults"][key] = json!(value)
        }
    }
    for (key, value) in bez_panel_server::operator::exits(&inventory) {
        if cfg["defaults"][key].is_null() {
            cfg["defaults"][key] = value
        }
    }
    Ok(cfg)
}

pub(super) async fn load(db: &sqlx::PgPool, cfg: &V, id: &str) -> Result<V, String> {
    finalize(cfg, id, load_unpinned(db, cfg, id).await?)
}
// Not for delivery: the LAN lane takes only the US outbounds out of the regional config.
pub(super) async fn load_unpinned(db: &sqlx::PgPool, cfg: &V, id: &str) -> Result<V, String> {
    let mut rows = json!({});
    if id == "us" {
        let users:Vec<V>=sqlx::query_scalar("SELECT json_build_object('id',vc.xray_uuid::text,'email',a.login)
 FROM vpn_clients vc JOIN accounts a ON a.id=vc.account_id WHERE vc.enabled AND a.enabled ORDER BY a.login").fetch_all(db).await.map_err(|e|format!("error: {e}"))?;
        rows["all"] = V::Array(users);
    } else {
        // Derive endpoint selection from the same topology used to render the config.
        let plan = generate(cfg, id, &rows).map_err(|e| format!("Error: {e}"))?;
        for ib in plan["inbounds"].as_array().into_iter().flatten() {
            let endpoint = match s(ib, "tag", "") {
                "api" => continue,
                "de-reality" => "de-direct",
                tag => tag,
            };
            rows[endpoint] = V::Array(engine_control::clients_for_endpoint(db, endpoint).await?);
        }
    }
    generate(cfg, id, &rows).map_err(|e| format!("Error: {e}"))
}
// Every consumer of a relay config (download and deploy) gets the reviewed pins.
fn finalize(cfg: &V, id: &str, doc: V) -> Result<V, String> {
    if !matches!(
        id,
        "ru" | "ru-smart" | "ru-full" | "ru-combined" | "regional-relays"
    ) {
        return Ok(doc);
    }
    let server = merged(
        &cfg["server_configs"],
        if id == "ru" { "ru-smart" } else { id },
    );
    bez_panel_server::relay_policy::pin_exits(doc, &server["relay_exit_pins"])
}
fn error(message: String, deploy: bool) -> Response {
    let body = if deploy {
        json!({"ok":false,"error":message})
    } else {
        json!({"error":message})
    };
    (StatusCode::INTERNAL_SERVER_ERROR, Json(body)).into_response()
}
async fn config(State(store): State<Store>, Path(id): Path<String>) -> Response {
    match async { load(&store.db, &secure().await?, &id).await }.await {
        Ok(doc) => Json(doc).into_response(),
        Err(e) => {
            let msg = e
                .strip_prefix("Error: ")
                .or_else(|| e.strip_prefix("error: "))
                .unwrap_or(&e);
            let status = if msg.contains("compatible endpoints") {
                StatusCode::UNPROCESSABLE_ENTITY
            } else {
                StatusCode::INTERNAL_SERVER_ERROR
            };
            (status, Json(json!({"error":msg}))).into_response()
        }
    }
}
async fn preview(State(store): State<Store>) -> Response {
    match async { load(&store.db, &secure().await?, "de").await }.await {
        Ok(doc) => Json(json!({"config":doc,"json":serde_json::to_string_pretty(&doc).unwrap()}))
            .into_response(),
        Err(e) => error(e, false),
    }
}
async fn deploy(State(store): State<Store>, Query(q): Query<HashMap<String, String>>) -> Response {
    let cfg = match secure().await {
        Ok(v) => v,
        Err(e) => return error(e, true),
    };
    let Some(target) = vps_io::select(&cfg, q.get("vps").map(String::as_str)) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error":"VPS not configured"})),
        )
            .into_response();
    };
    let id = q
        .get("server")
        .filter(|x| !x.is_empty())
        .map_or("de", String::as_str);
    let doc = match load(&store.db, &cfg, id).await {
        Ok(v) => v,
        Err(e) => return error(e, true),
    };
    let data = serde_json::to_string_pretty(&doc).unwrap();
    if let Err(e) = engine_control::update_xray_config(&target, &data).await {
        return error(
            if e.is_empty() {
                "Failed to write config".into()
            } else {
                e
            },
            true,
        );
    }
    if let Err(e) = engine_control::restart_xray(&target).await {
        return error(
            if e.is_empty() {
                "Failed to restart Xray".into()
            } else {
                e
            },
            true,
        );
    }
    let summary:Vec<_>=doc["inbounds"].as_array().into_iter().flatten().map(|ib|json!({"tag":ib["tag"],"port":ib["port"],"clients":ib["settings"]["clients"].as_array().map_or(0,Vec::len)})).collect();
    Json(json!({"ok":true,"serverId":id,"message":format!("Deployed {id} config with {} inbounds",summary.len()),"inbounds":summary})).into_response()
}
#[test]
fn an_exit_without_a_name_is_an_error() {
    let relay = |defaults: V| {
        generate(
            &json!({"defaults":defaults,"server_configs":{"ru":{"relay_uuid":"demo"}}}),
            "ru",
            &V::Null,
        )
    };
    assert!(relay(json!({})).is_err());
    let names = bez_panel_server::operator::exits(&json!({
        "vpsRegistry":[{"id":"vpn2","domain":"vpn2.example.com"}],
        "macosIpByHost":{"vpn2.example.com":"192.0.2.15"}
    }));
    let doc = relay(names.into_iter().map(|(k, v)| (k.to_owned(), v)).collect()).unwrap();
    assert_eq!(doc["outbounds"][0]["protocol"], "blackhole");
    let exit = doc["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|outbound| outbound["tag"] == "to-de-httpupgrade")
        .unwrap();
    assert_eq!(exit["settings"]["vnext"][0]["address"], "192.0.2.15");
}

#[test]
fn rejects_invalid_regional_options() {
    for (options, expected) in [
        (
            json!({"geo_auto_enabled":1}),
            "regional-relays.geo_auto_enabled must be a boolean",
        ),
        (
            json!({"tailscale_autoheal_enabled":true,"de_tailscale_address":"100.064.1.1"}),
            "de_tailscale_address must be canonical Tailscale IPv4",
        ),
        (
            json!({"fi_tcp_dialer_socks_port":"65536"}),
            "FI TCP dialer SOCKS port must be an integer from 1 to 65535",
        ),
        (
            json!({"us_transport":"hysteria2"}),
            "us HY2 auth is required",
        ),
        (
            json!({"smart_aivpn_enabled":true}),
            "Smart AIVPN requires the existing US TCP SOCKS route",
        ),
    ] {
        assert_eq!(
            generate(
                &json!({"server_configs":{"regional-relays":options}}),
                "regional-relays",
                &V::Null
            )
            .unwrap_err(),
            expected
        )
    }
}

// Captured from src/xray-configs.ts serverConfig with synthetic endpoint rows.
#[test]
fn parity() {
    let fixtures: serde_json::Value =
        serde_json::from_str(include_str!("xray_generate/parity.json")).unwrap();
    assert_eq!(fixtures.as_array().unwrap().len(), 9);
    for f in fixtures.as_array().unwrap() {
        let actual = generate(&f["secure"], f["id"].as_str().unwrap(), &f["clients"]).unwrap();
        if f["id"] != "de" && f["id"] != "us" {
            let outbounds = actual["outbounds"].as_array().unwrap();
            assert_eq!(outbounds[0]["protocol"], "blackhole");
            assert!(outbounds.iter().all(|o| o["protocol"] != "freedom"));
            assert_eq!(actual["routing"]["rules"][0]["outboundTag"], "block");
        }
        assert_eq!(actual, f["config"]);
        assert_eq!(actual.to_string(), f["config"].to_string());
    }
}

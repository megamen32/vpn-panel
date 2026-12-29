use super::{dns, Store, UNAVAILABLE};
#[path = "account_page.rs"]
mod account_page;
#[path = "clash.rs"]
mod clash;
#[path = "deploy_sing_box.rs"]
pub(super) mod deploy_sing_box;
#[path = "happ.rs"]
mod happ;
#[path = "server_data.rs"]
mod server_data;
#[path = "sing_box.rs"]
mod sing_box;
#[path = "xray.rs"]
mod xray;
use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Router,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use bez_domain::account_endpoint_scope::{
    eligible, health_bucket, AccountScope, Grade, HealthEvidence,
};
use bez_panel_server::{
    subscription_happ_text::happ_text_body, subscription_hysteria2::*,
    subscription_plain::plain_body, subscription_v2ray::v2ray_body, subscription_vless::*,
};
use bez_platform::routing::{compile_vpn_routing_rules, RoutingRule, RoutingTarget};
use bez_telemetry::endpoint_scores::endpoint_score;
use serde::Deserialize;
use serde_json::{json, Value};
use std::{collections::HashMap, sync::Arc};

#[derive(Deserialize)]
struct Defaults {
    domain_strategy: Option<String>,
    flow: String,
    sni: String,
    fingerprint: String,
    fragment: Option<String>,
}
#[derive(Deserialize)]
struct Provider {
    provider_code: String,
}
#[derive(Deserialize)]
struct Secure {
    defaults: Defaults,
    happ: Provider,
}
struct Context {
    catalog: happ::Catalog,
    geo: std::path::PathBuf,
    store: Store,
    base: String,
    secure: Secure,
    greetings: server_data::Greetings,
}
pub(super) async fn configure(
    app: Router,
    store: Store,
    base: &str,
    geo: std::path::PathBuf,
) -> std::io::Result<Router> {
    let Some(path) = std::env::var_os("VPN_PANEL_SECURE_CONFIG") else {
        return Ok(app);
    };
    let infra = serde_json::from_slice(&tokio::fs::read(server_data::file()).await?)?;
    let broken = || std::io::Error::other("invalid infrastructure configuration");
    let greetings = server_data::greetings(&infra).ok_or_else(broken)?;
    let catalog = server_data::catalog(&infra).ok_or_else(broken)?;
    let secure = serde_json::from_value(
        bez_panel_server::catalog_sync::sync_catalog_from_secure_config(
            &store.db,
            std::path::Path::new(&path),
            &infra,
        )
        .await?,
    )?;
    let state = Arc::new(Context {
        catalog,
        geo,
        store,
        base: base.trim_end_matches('/').to_owned(),
        secure,
        greetings,
    });
    Ok(app.merge(
        Router::new()
            .route("/sub/:token/plain", get(text))
            .route("/sub/:token/happ-json", get(text))
            .route("/sub/:token/sing-box", get(text))
            .route("/sub/:token/xray-json", get(text))
            .route("/sub/:token/clash", get(text))
            .route("/sub/:token/v2ray", get(text))
            .route("/sub/:token/happ", get(text))
            // A subscription carries the keys of its owner.
            .layer(axum::middleware::map_response(super::bootstrap::no_store))
            .merge(happ::routes())
            .merge(account_page::routes())
            .with_state(state),
    ))
}

#[derive(Deserialize, Clone)]
struct Endpoint {
    id: String,
    label: String,
    kind: String,
    address: String,
    port: u16,
    sort_order: i64,
    config: Value,
    latency_ms: Option<i64>,
    pass_count: Option<u32>,
    fail_count: Option<u32>,
    checked: Option<i64>,
    effective: Option<u32>,
    reliability: Option<f64>,
    median: Option<f64>,
}
fn health(e: &Endpoint) -> Option<HealthEvidence> {
    Some(HealthEvidence {
        checked_at_ms: e.checked,
        pass_count: e.pass_count?,
        fail_count: e.fail_count?,
    })
}
fn grade(e: &Endpoint) -> Option<Grade> {
    Some(Grade {
        effective_observations: e.effective?,
        score: endpoint_score(e.reliability, e.median),
    })
}
fn order(rows: &[Endpoint], working: bool, now: i64) -> Vec<&Endpoint> {
    let verified = |e: &Endpoint| eligible(true, AccountScope::Working, health(e), now);
    let restrict = working && rows.iter().any(verified);
    let tier = |e: &Endpoint| health_bucket(health(e), grade(e), now) as u8;
    let score = |e: &Endpoint| {
        grade(e)?
            .score
            .map(|s| if e.kind == "hysteria2" { s - 2.0 } else { s })
    };
    let rate = |h: HealthEvidence| {
        h.pass_count as f64 / (h.pass_count as f64 + h.fail_count as f64).max(1.0)
    };
    // Preserve the prior pairwise comparison when one side has no measurement.
    let compare = |a: &Endpoint, b: &Endpoint| {
        tier(b)
            .cmp(&tier(a))
            .then_with(|| {
                score(b)
                    .zip(score(a))
                    .map(|(x, y)| x.total_cmp(&y))
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .then_with(|| {
                health(b)
                    .zip(health(a))
                    .map(|(x, y)| rate(x).total_cmp(&rate(y)))
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .then_with(|| score(b).is_some().cmp(&score(a).is_some()))
            .then_with(|| {
                a.latency_ms
                    .unwrap_or(i64::MAX)
                    .cmp(&b.latency_ms.unwrap_or(i64::MAX))
            })
            .then_with(|| a.sort_order.cmp(&b.sort_order))
            .then_with(|| a.id.cmp(&b.id))
    };
    rows.iter()
        .filter(|e| !restrict || verified(e))
        .fold(Vec::new(), |mut ordered, item| {
            let at = ordered.partition_point(|other| compare(item, other).is_ge());
            ordered.insert(at, item);
            ordered
        })
}
fn link(e: &Endpoint, uuid: &str, d: &Defaults) -> Option<String> {
    let field = |k: &str| e.config[k].as_str();
    if e.kind == "hysteria2" {
        return hysteria2_link(
            &Hysteria2Endpoint {
                id: &e.id,
                label: &e.label,
                address: &e.address,
                port: e.port,
                enabled: true,
                sni: field("sni"),
                query_sni: e.config["query"]["sni"].as_str(),
                obfs: field("obfs"),
                obfs_password: field("obfs_password"),
            },
            uuid,
        );
    }
    let query: Vec<_> = e.config["query"]
        .as_object()
        .into_iter()
        .flatten()
        .filter_map(|(k, v)| Some((k.as_str(), v.as_str()?)))
        .collect();
    let kind = if matches!(e.kind.as_str(), "" | "vless-reality") {
        VlessKind::Reality
    } else {
        VlessKind::Transport
    };
    vless_link(
        &VlessEndpoint {
            id: &e.id,
            label: &e.label,
            address: &e.address,
            port: e.port,
            enabled: true,
            kind,
            query: &query,
            public_key: field("public_key"),
            short_id: field("short_id"),
            flow: field("flow"),
            sni: field("sni"),
            fingerprint: field("fingerprint"),
            fragment: field("fragment"),
        },
        uuid,
        &VlessDefaults {
            flow: &d.flow,
            sni: &d.sni,
            fingerprint: &d.fingerprint,
            fragment: d.fragment.as_deref(),
        },
        &VlessOptions::default(),
    )
}
fn routing(base: &str, rules: &[RoutingRule]) -> String {
    let rules = compile_vpn_routing_rules(rules);
    let values = |direct: bool, ip: bool| {
        let list = rules
            .iter()
            .filter(|r| (r.through.first() == Some(&RoutingTarget::Direct)) == direct)
            .flat_map(|r| if ip { &r.ip } else { &r.domain })
            .map(String::as_str);
        if !direct {
            return list.collect::<Vec<_>>();
        }
        let mut seen = std::collections::HashSet::new();
        list.chain([if ip {
            "geoip:ru"
        } else {
            "geosite:category-ru"
        }])
        .filter(|s| seen.insert(*s))
        .collect()
    };
    let data = json!({"Name":"Relay-managed routing","GlobalProxy":"true","RemoteDNSType":"DoH","RemoteDNSDomain":"https://dns.google/dns-query","RemoteDNSIP":"8.8.8.8","DomesticDNSType":"DoU","DomesticDNSDomain":"77.88.8.8","DomesticDNSIP":"77.88.8.8","Geoipurl":format!("{base}/geo/geoip.dat"),"Geositeurl":format!("{base}/geo/geosite.dat"),"LastUpdated":"","DnsHosts":{"dns.google":"8.8.8.8","cloudflare-dns.com":"1.1.1.1"},"DirectSites":values(true,false),"DirectIp":values(true,true),"ProxySites":values(false,false),"ProxyIp":values(false,true),"BlockSites":[],"BlockIp":[],"DomainStrategy":"IPIfNonMatch","FakeDNS":"false"});
    format!("happ://routing/onadd/{}", STANDARD.encode(data.to_string()))
}
fn announce(
    g: &server_data::Greetings,
    login: &str,
    name: &str,
    day: usize,
    hour: i32,
    [theme, shared, special, line]: [f64; 4],
) -> String {
    let kind = match day {
        _ if (login.eq_ignore_ascii_case("oleg") && theme < 0.7) || shared < 0.12 => "oleg",
        1 if special < 0.4 => "monday",
        5 if special < 0.4 => "friday",
        0 | 6 if special < 0.6 => "weekend",
        0 | 6 => "general",
        _ => match hour {
            7..=11 => "morning",
            12..=16 => "day",
            17..=21 => "evening",
            _ => "night",
        },
    };
    let text = g
        .pools
        .get(kind)
        .or_else(|| g.pools.get("general"))
        .and_then(|v| v.get((line * v.len() as f64) as usize))
        .map(String::as_str)
        .unwrap_or("{name}");
    let name = g.names.get(login).map(String::as_str).unwrap_or(name);
    let weekday = [
        "воскресенье",
        "понедельник",
        "вторник",
        "среду",
        "четверг",
        "пятницу",
        "субботу",
    ][day];
    format!(
        "base64:{}",
        STANDARD.encode(text.replace("{name}", name).replace("{weekday}", weekday))
    )
}
async fn capture(store: &Store, id: i64, h: &HeaderMap) -> Result<(), sqlx::Error> {
    let get = |key: &str| h.get(key).and_then(|v| v.to_str().ok());
    let Some(hwid) = get("hwid")
        .map(str::trim)
        .filter(|s| (1..=128).contains(&s.encode_utf16().count()))
    else {
        return Ok(());
    };
    let mut tx = store.db.begin().await?;
    sqlx::query("SELECT account_id FROM happ_installs WHERE account_id=$1 FOR UPDATE")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("INSERT INTO happ_hwids(account_id,install_code,hwid,device_name,device_model,os_version,app_version,last_seen_at)
        SELECT $1,i.install_code,$2,$3,$4,$5,$6,now() FROM happ_installs i WHERE i.account_id=$1 AND
        (i.install_limit<=0 OR EXISTS(SELECT 1 FROM happ_hwids WHERE install_code=i.install_code AND hwid=$2) OR (SELECT count(*) FROM happ_hwids WHERE install_code=i.install_code)<i.install_limit)
        ON CONFLICT(install_code,hwid) DO UPDATE SET device_name=coalesce(excluded.device_name,happ_hwids.device_name),device_model=coalesce(excluded.device_model,happ_hwids.device_model),os_version=coalesce(excluded.os_version,happ_hwids.os_version),app_version=coalesce(excluded.app_version,happ_hwids.app_version),last_seen_at=now()")
        .bind(id).bind(hwid).bind(get("device-name")).bind(get("device-model")).bind(get("os-version")).bind(get("app-version")).execute(&mut *tx).await?;
    tx.commit().await
}
#[derive(Deserialize)]
struct Options {
    target: Option<String>,
    mode: Option<String>,
    diagnostic: Option<String>,
}
async fn endpoints(c: &Context, client: i64) -> Result<Vec<Endpoint>, StatusCode> {
    let rows = sqlx::query_scalar::<_, String>(include_str!("assigned.sql"))
        .bind(client)
        .fetch_all(&c.store.db)
        .await
        .map_err(|_| UNAVAILABLE)?;
    rows.iter()
        .map(|s| serde_json::from_str(s))
        .collect::<Result<Vec<Endpoint>, _>>()
        .map_err(|_| UNAVAILABLE)
}
async fn text(
    State(c): State<Arc<Context>>,
    Path(token): Path<String>,
    uri: axum::http::Uri,
    axum::extract::Query(options): axum::extract::Query<Options>,
    headers: HeaderMap,
) -> Result<Response, StatusCode> {
    let format = uri.path().rsplit('/').next();
    let xray = format == Some("xray-json");
    let happ = format == Some("happ-json");
    if happ
        && !matches!(
            options.target.as_deref(),
            None | Some("external-mac" | "external-wireless-android" | "lan-server44")
        )
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let diagnostic = xray && options.diagnostic.is_some();
    if diagnostic && options.diagnostic.as_deref() != Some("1") {
        return Err(StatusCode::BAD_REQUEST);
    }
    let mode = if matches!(format, Some("sing-box" | "clash")) {
        Some(
            bez_panel_server::subscription_sing_box::Mode::from_query(options.mode.as_deref())
                .map_err(|_| StatusCode::BAD_REQUEST)?,
        )
    } else {
        None
    };
    let row=sqlx::query_as::<_,(i64,i64,String,String,String,bool,bool,i64,i32,i32)>("UPDATE subscription_tokens s SET last_used_at=now() FROM vpn_clients v JOIN accounts a ON a.id=v.account_id WHERE s.token=$1 AND s.client_id=v.id AND s.enabled AND v.enabled AND a.enabled RETURNING a.id,v.id,v.xray_uuid::text,a.login,a.display_name,a.endpoint_scope='working',a.routing_enabled AND a.role='user',floor(extract(epoch FROM now())*1000)::bigint,extract(dow FROM now() at time zone 'Europe/Moscow')::int,extract(hour FROM now() at time zone 'Europe/Moscow')::int")
        .bind(token).fetch_optional(&c.store.db).await.map_err(|_|UNAVAILABLE)?;
    let Some((id, client, uuid, login, name, working, enabled, now, day, hour)) = row else {
        return Ok(if mode.is_some() || xray || happ {
            (
                StatusCode::NOT_FOUND,
                axum::Json(json!({"error":"subscription not found"})),
            )
                .into_response()
        } else {
            (StatusCode::NOT_FOUND, "subscription not found").into_response()
        });
    };
    if diagnostic && !super::health::valid_key(&headers, c.store.health_key.as_deref()) {
        return Ok((
            StatusCode::FORBIDDEN,
            axum::Json(json!({"error":"diagnostic subscription requires health authorization"})),
        )
            .into_response());
    }
    let rows = endpoints(&c, client).await?;
    let assigned = if diagnostic {
        rows.iter().collect()
    } else {
        order(&rows, working, now)
    };
    let _ = capture(&c.store, id, &headers).await;
    if xray {
        let domains = tokio::fs::read(c.geo.join("ru-domains.json"))
            .await
            .ok()
            .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
            .and_then(|data| {
                data["domains"]
                    .as_array()
                    .map(|v| v.iter().filter(|x| x.is_string()).cloned().collect())
            })
            .unwrap_or_default();
        let doc =
            xray::document(&assigned, &uuid, &c.secure.defaults, domains).ok_or(UNAVAILABLE)?;
        return Ok(axum::Json(doc).into_response());
    }
    if let Some(mode) = mode {
        if format == Some("clash") {
            let doc = clash::document(&assigned, &uuid, &c.secure.defaults, mode, &c.base)
                .map_err(|_| UNAVAILABLE)?;
            return Ok(([("content-type", "text/yaml; charset=utf-8")], doc).into_response());
        }
        let doc = sing_box::document(&assigned, &uuid, &c.secure.defaults, mode, &c.base)
            .map_err(|_| UNAVAILABLE)?;
        return Ok(axum::Json(doc).into_response());
    }
    let policy = if enabled || happ {
        dns::read_policy(&c.store.policy).await?.rules
    } else {
        vec![]
    };
    let route = enabled.then(|| routing(&c.base, &policy));
    let body = if happ {
        let doc = happ::render(&c, &assigned, &uuid, &policy, options.target.as_deref()).await?;
        axum::Json(doc).into_response()
    } else {
        let lines: Vec<_> = assigned
            .into_iter()
            .filter_map(|e| link(e, &uuid, &c.secure.defaults))
            .collect();
        let plain = plain_body(&lines);
        match format {
            Some("happ") => happ_text_body(route.as_deref(), &plain),
            Some("v2ray") => v2ray_body(&plain),
            _ => plain,
        }
        .into_response()
    };
    let message = announce(
        &c.greetings,
        &login,
        &name,
        day as usize,
        hour,
        rand::random(),
    );
    let mut response = (
        [
            ("profile-title", "BezVPN"),
            ("profile-update-interval", "1"),
            ("routing-enable", if enabled { "1" } else { "0" }),
            ("providerid", &c.secure.happ.provider_code),
            ("announce", &message),
        ],
        body,
    )
        .into_response();
    if let Some(value) = route {
        response
            .headers_mut()
            .insert("routing", value.parse().map_err(|_| UNAVAILABLE)?);
    }
    Ok(response)
}

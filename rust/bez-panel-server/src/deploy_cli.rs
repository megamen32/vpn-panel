//! Render only. Deployment and transport remain in deploy-all.sh.
use super::{dns, subscriptions::deploy_sing_box, xray_generate};
use bez_panel_server::operator;
use serde_json::{json, Value as V};
use std::{
    io::{self, Write},
    path::Path,
};
#[path = "deploy_lan.rs"]
mod lan;
#[path = "deploy_telegram.rs"]
mod telegram;
type Result<T> = io::Result<T>;
fn invalid() -> io::Error {
    io::Error::other("invalid deployment input")
}
fn array(v: &V) -> Result<&Vec<V>> {
    v.as_array().ok_or_else(invalid)
}
fn string(v: &V) -> Result<&str> {
    v.as_str()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(invalid)
}
fn require(ok: bool) -> Result<()> {
    ok.then_some(()).ok_or_else(invalid)
}
async fn read(path: &str) -> Result<V> {
    Ok(serde_json::from_slice(&tokio::fs::read(path).await?)?)
}
fn path(key: &str, default: &str) -> String {
    std::env::var(key)
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| default.into())
}
const BASE: &str = "deploy/server-88/xray/config.json";
const LANE: &str = "deploy/server-88/telegram-transparent-lane.json";

async fn database() -> Result<sqlx::PgPool> {
    sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect(&std::env::var("DATABASE_URL").map_err(|_| invalid())?)
        .await
        .map_err(|_| io::Error::other("deployment database unavailable"))
}

// The server-44 script always deploys FI Reality with Telegram TPROXY.
async fn lan44() -> Result<V> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let info = tokio::fs::metadata(super::vps_io::config_path()).await?;
        require(info.permissions().mode() & 0o077 == 0)?;
    }
    let cfg = xray_generate::secure().await.map_err(|_| invalid())?;
    let base = read(&path("LAN_SMART_EDGE_SOURCE_CONFIG", BASE)).await?;
    let file = path("LAN_SMART_EDGE_REGIONAL_CONFIG", "");
    let regional = if file.is_empty() {
        xray_generate::load(&database().await?, &cfg, "regional-relays")
            .await
            .map_err(|_| io::Error::other("Xray generation failed"))?
    } else {
        read(&file).await?
    };
    let infra = operator::load().await?.unwrap_or_default();
    let listen = match path("LAN_SMART_EDGE_LISTEN_IP", "") {
        listen if listen.is_empty() => {
            operator::required(&infra, "/networkMap/standbyEdgeAddress")?.to_owned()
        }
        listen => listen,
    };
    let edge = lan::fi_edge(base, &regional, &listen)?;
    let mut lane = read(LANE).await?;
    lane["target"]["candidate"]["outboundTag"] = json!("telegram-auto");
    lane["tproxy"]["listenAddress"] = json!("0.0.0.0");
    telegram::standby(
        telegram::candidate(edge, &lane)?,
        &cfg["server_configs"]["regional-relays"],
        &infra,
    )
}

pub(crate) async fn run(target: &str) -> Result<()> {
    if target == "router-domains" {
        let file = path(
            "VPN_PANEL_SMART_DNS_POLICY",
            "/etc/vpn-panel/smart-dns-policy.json",
        );
        let domains = dns::read_policy(Path::new(&file))
            .await
            .map_err(|_| invalid())?
            .router_domains();
        require(!domains.is_empty())?;
        for domain in domains {
            writeln!(io::stdout().lock(), "{domain}")?;
        }
        return Ok(());
    }
    let output = match target {
        "lan44" => lan44().await?,
        "telegram-validation" => telegram::validate(&read(LANE).await?)?,
        "telegram-candidate" => telegram::candidate(read(BASE).await?, &read(LANE).await?)?,
        "de" | "us" | "server44" | "server88" => {
            let cfg = xray_generate::secure().await.map_err(|_| invalid())?;
            let db = database().await?;
            if target == "server44" {
                deploy_sing_box::render(&db, &cfg, &operator::load().await?.unwrap_or_default())
                    .await?
            } else {
                let id = if target == "server88" {
                    "regional-relays"
                } else {
                    target
                };
                let generated = xray_generate::load(&db, &cfg, id)
                    .await
                    .map_err(|_| io::Error::other("Xray generation failed"))?;
                if target == "server88" {
                    let base = read(&path("TELEGRAM_BASE_CONFIG", BASE)).await?;
                    let projection = match read(&path(
                        "VPN_PANEL_SERVICE_CATALOG_ACTIVE_PROJECTION",
                        "data/service-catalog-active-projection.json",
                    ))
                    .await
                    {
                        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
                        other => Some(other?),
                    };
                    let doc = lan::assemble(base, &generated, &cfg, projection.as_ref())?;
                    let doc = if path("TELEGRAM_TPROXY_ENABLE", "0") == "1" {
                        telegram::candidate(doc, &read(LANE).await?)?
                    } else {
                        doc
                    };
                    telegram::standby(
                        doc,
                        &cfg["server_configs"]["regional-relays"],
                        &operator::load().await?.unwrap_or_default(),
                    )?
                } else {
                    generated
                }
            }
        }
        _ => return Err(io::Error::other("unknown render-deploy target")),
    };
    let mut out = io::stdout().lock();
    serde_json::to_writer_pretty(&mut out, &output)?;
    writeln!(out)
}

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
                // server88 is a LAN projection, never a relay config.
                let generated = if target == "server88" {
                    xray_generate::load_unpinned(&db, &cfg, id).await
                } else {
                    xray_generate::load(&db, &cfg, id).await
                };
                let generated =
                    generated.map_err(|_| io::Error::other("Xray generation failed"))?;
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

//! Shared policies and public panel routes. Database adapters live in the binary.
pub mod account_mutation;
pub mod account_pg_port;
pub mod account_update;
pub mod allowlist;
#[cfg(feature = "subscription-pg-sqlx")]
pub mod catalog_sync;
pub mod invitation;
pub mod operator;
pub mod presentation;
mod presentation_admin;
pub mod presentation_dashboard;
mod presentation_install;
mod presentation_login;
pub mod presentation_router_desync;
mod presentation_shell;
#[cfg(feature = "subscription-pg-sqlx")]
pub mod private_json;
pub mod restricted_probe;
#[cfg(test)]
mod restricted_probe_tests;
pub mod session_admission;
pub mod subscription_clash;
pub mod subscription_gift;
pub mod subscription_happ_quality;
pub mod subscription_happ_text;
pub mod subscription_hysteria2;
pub mod subscription_pg_port;
pub mod subscription_plain;
pub mod subscription_sing_box;
#[cfg(feature = "subscription-pg-sqlx")]
pub mod subscription_sqlx;
pub mod subscription_token;
pub mod subscription_v2ray;
pub mod subscription_vless;
#[cfg(feature = "subscription-pg-sqlx")]
pub mod telemetry_migration;
pub mod transition;

pub use presentation_install::{InstallBaseUrl, InvalidInstallBaseUrl};

use axum::{
    body::{Body, Bytes},
    extract::{Path, State},
    http::{header, StatusCode},
    response::Response,
    routing::get,
    Router,
};
use std::path::{Path as FsPath, PathBuf};
use std::time::Duration;
use tokio::{fs, io::AsyncReadExt, time::timeout};

const MAX_ASSET_BYTES: u64 = 64 * 1024 * 1024;
const ASSET_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum GeoAsset {
    GeoIp,
    GeoSite,
    RuDomains,
    SingboxDomains,
    SingboxIps,
}

impl GeoAsset {
    fn parse(name: &str) -> Option<Self> {
        match name {
            "geoip.dat" => Some(Self::GeoIp),
            "geosite.dat" => Some(Self::GeoSite),
            "ru-domains.json" => Some(Self::RuDomains),
            "singbox-ru-domains.json" => Some(Self::SingboxDomains),
            "singbox-ru-ips.json" => Some(Self::SingboxIps),
            _ => None,
        }
    }

    fn filename(self) -> &'static str {
        match self {
            Self::GeoIp => "geoip.dat",
            Self::GeoSite => "geosite.dat",
            Self::RuDomains => "ru-domains.json",
            Self::SingboxDomains => "singbox-ru-domains.json",
            Self::SingboxIps => "singbox-ru-ips.json",
        }
    }
}

enum GeoReply {
    Unknown,
    Unavailable,
    Available(Vec<u8>),
}

fn geo_response(reply: GeoReply) -> Response {
    let (status, cache, content_type, body) = match reply {
        GeoReply::Unknown => (
            StatusCode::NOT_FOUND,
            "no-store",
            "application/json; charset=utf-8",
            Body::from(r#"{"error":"unknown geo asset"}"#),
        ),
        GeoReply::Unavailable => (
            StatusCode::SERVICE_UNAVAILABLE,
            "no-store",
            "application/json; charset=utf-8",
            Body::from(r#"{"error":"geo asset is not available"}"#),
        ),
        GeoReply::Available(data) => {
            return Response::builder()
                .status(StatusCode::OK)
                .header(header::CACHE_CONTROL, "public, max-age=3600")
                .header(header::CONTENT_TYPE, "application/octet-stream")
                .header(header::CONTENT_LENGTH, data.len().to_string())
                .body(Body::from(data))
                .expect("static asset response headers");
        }
    };
    Response::builder()
        .status(status)
        .header(header::CACHE_CONTROL, cache)
        .header(header::CONTENT_TYPE, content_type)
        .body(body)
        .expect("static error response headers")
}

async fn read_asset(root: &FsPath, asset: GeoAsset) -> std::io::Result<Option<Vec<u8>>> {
    let path = root.join(asset.filename());
    let info = fs::symlink_metadata(&path).await?;
    if !info.is_file() || !(1..=MAX_ASSET_BYTES).contains(&info.len()) {
        return Ok(None);
    }
    // The operator owns this directory. Only fixed basenames can reach it.
    // Re-check the opened handle and cap the read even if the file grows.
    let file = fs::File::open(path).await?;
    let info = file.metadata().await?;
    if !info.is_file() || !(1..=MAX_ASSET_BYTES).contains(&info.len()) {
        return Ok(None);
    }
    let mut bytes = Vec::new();
    file.take(MAX_ASSET_BYTES + 1)
        .read_to_end(&mut bytes)
        .await?;
    Ok((!bytes.is_empty() && bytes.len() as u64 <= MAX_ASSET_BYTES).then_some(bytes))
}

#[derive(Clone)]
struct OldPages {
    install_html: Bytes,
}

pub fn known_geo(name: &str) -> bool {
    GeoAsset::parse(name).is_some()
}

pub async fn geo_asset(root: &FsPath, name: &str) -> Response {
    let Some(asset) = GeoAsset::parse(name) else {
        return geo_response(GeoReply::Unknown);
    };
    let reply = match timeout(ASSET_TIMEOUT, read_asset(root, asset)).await {
        Ok(Ok(Some(bytes))) => GeoReply::Available(bytes),
        _ => GeoReply::Unavailable,
    };
    geo_response(reply)
}

async fn geo(State(root): State<PathBuf>, Path(name): Path<String>) -> Response {
    geo_asset(&root, &name).await
}

fn html_response(body: Body) -> Response {
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/html")
        .body(body)
        .expect("static landing response headers")
}

/// The pages of the versions before 1.5.0, with commands to copy.
async fn landing() -> Response {
    html_response(Body::from(presentation::landing_page()))
}

async fn install(State(state): State<OldPages>) -> Response {
    html_response(Body::from(state.install_html))
}

/// The lists that the engine reads.
pub fn geo_router(asset_root: PathBuf) -> Router {
    Router::new()
        .route("/geo/:name", get(geo))
        .with_state(asset_root)
}
/// Validate the operator-provided base URL before creating the shadow routes.
/// Request headers are never used as public configuration.
pub fn old_pages(public_base_url: &str) -> Result<Router, InvalidInstallBaseUrl> {
    let base = InstallBaseUrl::parse(public_base_url)?;
    let state = OldPages {
        install_html: Bytes::from(presentation_install::install_page(base)),
    };
    Ok(Router::new()
        .route("/", get(landing))
        .route("/install", get(install))
        .with_state(state))
}
pub fn router(asset_root: PathBuf, public_base_url: &str) -> Result<Router, InvalidInstallBaseUrl> {
    Ok(geo_router(asset_root).merge(old_pages(public_base_url)?))
}

pub mod relay_policy;
pub mod traffic_stats;
#[cfg(all(unix, feature = "subscription-pg-sqlx"))]
pub mod xray_sync;

/// The level-zero identity provisioned for a panel-managed access key.
pub fn xray_user_email(login: &str, key_id: i64) -> String {
    format!("{login}#{key_id}")
}

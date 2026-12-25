//! Standalone panel migration candidate. It owns no authenticated routes.
#[cfg(all(target_os="linux",feature="native-login-runtime",feature="native-install-grants"))]
pub mod probe_runner_fixture_http;
pub mod probe_runner_owner;
#[cfg(all(target_os = "linux", feature = "subscription-pg-sqlx"))]
mod pinned_small_state;
#[cfg(all(target_os = "linux", feature = "subscription-pg-sqlx"))]
pub mod probe_runner_fixture;
#[cfg(feature="native-login-runtime")]
pub mod smart_dns_client_mutation;
#[cfg(feature="native-login-runtime")]
pub mod runtime_smart_dns_clients;
pub mod vpn_test_contract;
pub mod vpn_test_ingest_write_plan;
#[cfg(feature = "subscription-pg-sqlx")]
pub mod vpn_test_ingest_fixture;
pub mod admin_test_plan;
pub mod account_mutation;
#[cfg(feature = "subscription-pg-sqlx")]
pub mod service_catalog_plan_http;
pub mod smart_dns_geo_catalog;
pub mod smart_dns_page_http;
pub mod smart_dns_restricted_status;
#[cfg(feature = "subscription-pg-sqlx")]
pub mod smart_dns_policy_reader;
#[cfg(feature = "subscription-pg-sqlx")]
pub mod smart_dns_route_check;
#[cfg(feature = "subscription-pg-sqlx")]
pub mod smart_dns_page_query;
#[cfg(feature = "subscription-pg-sqlx")]
pub mod smart_dns_page_clock;
#[cfg(feature = "subscription-pg-sqlx")]
pub mod routing_compat_http;
#[cfg(feature = "subscription-pg-sqlx")]
pub mod smart_dns_page_native_read;
pub mod smart_dns_delivery_status;
#[cfg(feature = "subscription-pg-sqlx")]
pub mod admin_user_context_sqlx;
pub mod admin_users_http;
#[cfg(feature = "subscription-pg-sqlx")]
pub mod admin_users_sqlx;
pub mod account_pg_port;
pub mod account_update;
pub mod api_key_admission;
#[cfg(feature = "subscription-pg-sqlx")]
pub mod account_sqlx;
#[cfg(feature = "subscription-pg-sqlx")]
pub mod credential_sqlx;
#[cfg(feature = "subscription-pg-sqlx")]
pub mod session_issuance_sqlx;
pub mod subscription_happ_json;
pub mod subscription_mobileconfig;
pub mod subscription_qr;
pub mod subscription_xray;
pub mod presentation;
mod presentation_install;
mod presentation_login;
mod presentation_shell;
pub mod session_admission;
#[cfg(feature = "legacy-node-scrypt")]
pub mod legacy_node_scrypt;
#[cfg(feature = "native-login-runtime")]
pub mod runtime_session_login;
#[cfg(feature = "subscription-pg-sqlx")]
pub mod session_login_http;
pub mod session_logout_http;
pub mod subscription_clash;
pub mod subscription_happ_quality;
pub mod subscription_happ_text;
pub mod subscription_hysteria2;
pub mod subscription_pg_port;
pub mod subscription_plain;
pub mod subscription_sing_box;
#[cfg(feature = "subscription-pg-sqlx")]
pub mod subscription_macos_config;
#[cfg(feature = "subscription-pg-sqlx")]
pub mod subscription_sqlx;
#[cfg(feature = "subscription-pg-sqlx")]
pub use subscription_sqlx::account_bundle_sqlx;
#[cfg(feature = "subscription-pg-sqlx")]
pub mod subscription_sqlx_http;
#[cfg(feature = "subscription-pg-sqlx")]
pub mod session_sqlx;
pub mod subscription_token;
pub mod subscription_v2ray;
pub mod subscription_vless;
pub mod vps_config_owner_decision;

pub use presentation_install::InvalidInstallBaseUrl;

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
struct PanelState {
    asset_root: PathBuf,
    install_html: Bytes,
}

async fn geo(State(state): State<PanelState>, Path(name): Path<String>) -> Response {
    let Some(asset) = GeoAsset::parse(&name) else {
        return geo_response(GeoReply::Unknown);
    };
    let reply = match timeout(ASSET_TIMEOUT, read_asset(&state.asset_root, asset)).await {
        Ok(Ok(Some(bytes))) => GeoReply::Available(bytes),
        _ => GeoReply::Unavailable,
    };
    geo_response(reply)
}

fn html_response(body: Body) -> Response {
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/html")
        .body(body)
        .expect("static landing response headers")
}

async fn landing() -> Response {
    html_response(Body::from(presentation::landing_page()))
}

async fn install(State(state): State<PanelState>) -> Response {
    html_response(Body::from(state.install_html))
}

/// Validate the operator-provided base URL before creating the shadow routes.
/// Request headers are never used as public configuration.
pub fn router(asset_root: PathBuf, public_base_url: &str) -> Result<Router, InvalidInstallBaseUrl> {
    let base = presentation_install::InstallBaseUrl::parse(public_base_url)?;
    let state = PanelState {
        asset_root,
        install_html: Bytes::from(presentation_install::install_page(base)),
    };
    Ok(Router::new()
        .route("/", get(landing))
        .route("/install", get(install))
        .route("/geo/:name", get(geo))
        .with_state(state))
}

#[cfg(feature = "subscription-pg-sqlx")]
pub mod service_catalog_draft_reader;

#[cfg(feature = "subscription-pg-sqlx")]
pub mod smart_dns_saved_rules_admission;

#[cfg(all(feature = "subscription-pg-sqlx", target_os = "linux"))]
pub mod smart_dns_policy_transaction;

#[cfg(all(feature = "subscription-pg-sqlx", target_os = "linux"))]
mod directory_transaction_lock;

#[cfg(all(feature = "subscription-pg-sqlx", target_os = "linux"))]
pub mod secure_config_transaction;

#[cfg(feature = "subscription-pg-sqlx")]
pub mod smart_dns_delivery_http;

#[cfg(all(feature = "subscription-pg-sqlx", target_os = "linux"))]
pub mod runtime_delivery;
#[cfg(all(feature="subscription-pg-sqlx",target_os="linux"))]
pub mod runtime_smart_dns_page;
#[cfg(all(target_os = "linux", feature = "subscription-pg-sqlx"))]
pub mod runtime_catalog_plan;

#[cfg(feature = "subscription-pg-sqlx")]
pub mod account_pages_http;

#[cfg(feature = "native-install-grants")]
pub mod install_grant;

#[cfg(feature = "native-install-grants")]
pub mod account_install;

#[cfg(feature = "native-install-grants")]
pub mod installer_publication;

pub mod account_link_slots;

#[cfg(feature = "subscription-pg-sqlx")]
pub mod account_slot_scope;

#[cfg(all(feature = "subscription-pg-sqlx", feature = "native-install-grants"))]
pub mod account_composed_source;

#[cfg(all(target_os = "linux", feature = "native-login-runtime", feature = "native-install-grants"))]
pub mod runtime_account;

#[cfg(feature = "native-install-grants")]
pub mod installer_download_http;
#[cfg(all(target_os="linux",feature="native-login-runtime",feature="native-install-grants"))]
pub mod personal_zip_fixture;

#[cfg(feature = "subscription-pg-sqlx")]
pub mod vpn_tests_read;

#[cfg(feature = "subscription-pg-sqlx")]
mod admin_write_request;
#[cfg(feature = "native-login-runtime")]
pub mod runtime_account_mutation;

#[cfg(all(target_os="linux",feature="subscription-pg-sqlx"))]
pub mod runtime_admin_tests_page;

pub mod admin_test_target_change;

#[cfg(all(target_os="linux",feature="subscription-pg-sqlx"))]
pub mod test_plan_owner;

#[cfg(all(target_os="linux",feature="subscription-pg-sqlx"))]
pub mod probe_persistent_fixture;

pub mod happ_admin_settings;

#[cfg(feature="subscription-pg-sqlx")]
pub mod runtime_happ_settings;

// Candidate exact admin detail service sections, not mounted.
#[cfg(feature = "subscription-pg-sqlx")]
pub mod presentation_admin_detail_services;

// Candidate targeted detail credential projection, not mounted.
#[cfg(all(feature = "native-install-grants", feature = "subscription-pg-sqlx"))]
pub mod admin_user_detail_display;

// Candidate exact admin detail diagnostic/support sections.
#[cfg(feature = "subscription-pg-sqlx")]
pub mod presentation_admin_detail_support;

#[cfg(all(target_os="linux",feature="native-login-runtime",feature="native-install-grants"))]
mod admin_detail_support_read;

#[cfg(all(target_os="linux",feature="native-login-runtime",feature="native-install-grants"))]
mod admin_detail_snapshot;

#[cfg(all(target_os="linux",feature="native-login-runtime",feature="native-install-grants"))]
pub mod runtime_admin_detail;

#[cfg(feature="subscription-pg-sqlx")]
pub mod geo_auto_status;

#[cfg(all(test,target_os="linux",feature="subscription-pg-sqlx"))]
mod geo_auto_transport_tests;

#[cfg(all(target_os="linux",feature="subscription-pg-sqlx"))]
mod geo_auto_transport;

#[cfg(all(target_os="linux",feature="subscription-pg-sqlx"))]
pub mod geo_auto_moscow;

#[cfg(all(target_os="linux",feature="subscription-pg-sqlx"))]
pub mod runtime_geo_auto_status;

#[cfg(all(target_os="linux",feature="native-login-runtime",feature="native-install-grants"))]
pub mod runtime_admin_dashboard;

pub mod smart_dns_allowlist_contract;

pub mod presentation_smart_dns_allowlist;

#[cfg(all(target_os="linux",feature="subscription-pg-sqlx"))]
mod smart_dns_allowlist_transport;

#[cfg(all(target_os="linux",feature="subscription-pg-sqlx"))]
pub mod runtime_smart_dns_allowlist;

#[cfg(feature="native-login-runtime")]
pub mod account_lifecycle;

#[cfg(feature="native-login-runtime")]
mod account_lifecycle_role;
#[cfg(feature="native-login-runtime")]
mod account_lifecycle_sqlx;
#[cfg(feature="native-login-runtime")]
pub mod runtime_account_lifecycle;
#[cfg(all(target_os="linux",feature="native-login-runtime"))]
pub mod account_delete_fixture;
#[cfg(all(target_os="linux",feature="native-login-runtime"))]
pub mod runtime_account_delete_fixture;

pub mod endpoint_health_ingest;
#[cfg(all(target_os="linux",feature="native-login-runtime"))]
mod disposable_pg_owner;
#[cfg(all(target_os="linux",feature="native-login-runtime"))]
pub mod endpoint_health_fixture;
#[cfg(all(target_os="linux",feature="native-login-runtime"))]
pub mod runtime_endpoint_health_fixture;

pub mod vps_roster;

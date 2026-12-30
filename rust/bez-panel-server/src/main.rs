use std::{io, net::Ipv4Addr, path::PathBuf};
use tokio::net::TcpListener;
#[cfg(feature = "subscription-pg-sqlx")]
mod follow_author;
mod front;
mod packages;
#[cfg(feature = "subscription-pg-sqlx")]
mod releases;
mod runtime;
#[cfg(feature = "subscription-pg-sqlx")]
mod sessions;

const USAGE: &str = "usage: bez-panel-server <asset-directory> <loopback-port> <public-base-url>";

fn args() -> io::Result<(PathBuf, u16, String)> {
    let mut args = std::env::args_os().skip(1);
    let invalid = || io::Error::new(io::ErrorKind::InvalidInput, USAGE);
    let root = PathBuf::from(
        args.next()
            .filter(|arg| !arg.is_empty())
            .ok_or_else(invalid)?,
    );
    let port = args
        .next()
        .and_then(|arg| arg.to_str()?.parse::<u16>().ok())
        .ok_or_else(invalid)?;
    let public_base_url = args
        .next()
        .and_then(|arg| arg.into_string().ok())
        .ok_or_else(invalid)?;
    if args.next().is_some() {
        return Err(invalid());
    }
    Ok((root, port, public_base_url))
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> io::Result<()> {
    #[cfg(feature = "subscription-pg-sqlx")]
    if std::env::args_os()
        .skip(1)
        .eq([std::ffi::OsStr::new("refresh-router-desync-list")])
    {
        return sessions::router_desync::scheduled().await;
    }
    #[cfg(feature = "subscription-pg-sqlx")]
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("render-deploy")) {
        return sessions::deploy_cli::run(&std::env::args().nth(2).unwrap_or_default()).await;
    }
    #[cfg(feature = "subscription-pg-sqlx")]
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("reconcile-vps-registry"))
    {
        return sessions::reconcile_vps::run().await;
    }
    #[cfg(feature = "subscription-pg-sqlx")]
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("render-test-plan")) {
        return sessions::test_plan::render(
            std::env::args_os().skip(2).map(PathBuf::from).collect(),
        )
        .await;
    }
    #[cfg(feature = "subscription-pg-sqlx")]
    if std::env::args_os().nth(1).as_deref()
        == Some(std::ffi::OsStr::new("export-smart-dns-policy"))
    {
        return sessions::dns::export(std::env::args_os().skip(2)).await;
    }
    #[cfg(feature = "subscription-pg-sqlx")]
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("converge-router-lan")) {
        return sessions::converge::run().await;
    }
    #[cfg(feature = "subscription-pg-sqlx")]
    if std::env::args().nth(1).as_deref() == Some("follow-author") {
        return follow_author::run(&std::env::args().skip(2).collect::<Vec<_>>());
    }
    let (asset_root, port, public_base_url) = args()?;
    let catalog = packages::catalog(
        std::env::var_os("BEZ_DESKTOP_INSTALLERS_DIR"),
        std::env::var("BEZ_CLIENT_VERSION").ok(),
    )?;
    let app = bez_panel_server::geo_router(asset_root.clone())
        .merge(front::router(catalog.as_ref(), &public_base_url)?)
        .merge(catalog.map_or_else(axum::Router::new, packages::router));
    if !tokio::fs::metadata(&asset_root).await?.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "asset directory is required",
        ));
    }
    #[cfg(feature = "subscription-pg-sqlx")]
    let app = match std::env::var("BEZ_PANEL_DATABASE_URL") {
        Ok(url) => sessions::configure(app, &url, asset_root, public_base_url).await?,
        Err(std::env::VarError::NotPresent) => app,
        Err(_) => return Err(io::Error::other("invalid panel database URL")),
    };
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await?;
    println!("{}", listener.local_addr()?);
    axum::serve(listener, app).await
}

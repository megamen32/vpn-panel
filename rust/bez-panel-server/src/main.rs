use std::{io, net::Ipv4Addr, path::PathBuf};
use tokio::net::TcpListener;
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
    let (asset_root, port, public_base_url) = args()?;
    let app = bez_panel_server::router(asset_root.clone(), &public_base_url).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid configured public base URL",
        )
    })?;
    if !tokio::fs::metadata(&asset_root).await?.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "asset directory is required",
        ));
    }
    let app = packages::configure(
        app,
        std::env::var_os("BEZ_DESKTOP_INSTALLERS_DIR"),
        std::env::var("BEZ_CLIENT_VERSION").ok(),
    )?;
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

use axum::{
    body::Body,
    extract::{Path, State},
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Router,
};
use futures_util::stream;
use sha2::{Digest, Sha256};
use std::{ffi::OsString, io, path::PathBuf};
use tokio::{
    fs::File,
    io::{AsyncReadExt, AsyncSeekExt},
};

#[derive(Clone)]
pub(crate) struct Catalog {
    pub root: PathBuf,
    pub version: String,
}

/// The published installers and their version, or nothing when neither is set.
pub fn catalog(root: Option<OsString>, version: Option<String>) -> io::Result<Option<Catalog>> {
    let numeric = |version: &str| {
        version.split('.').count() == 3
            && version
                .split('.')
                .all(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
    };
    match (root, version) {
        (None, None) => Ok(None),
        (Some(root), Some(version)) if !root.is_empty() && numeric(&version) => Ok(Some(Catalog {
            root: PathBuf::from(root).join(&version),
            version,
        })),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "installer directory and numeric client version required together",
        )),
    }
}
pub fn router(catalog: Catalog) -> Router {
    Router::new()
        .route("/install/bez-package/:platform", get(download))
        .with_state(catalog)
}

pub(crate) const PLATFORMS: [&str; 6] = [
    "macos-arm64",
    "macos-x64",
    "windows-x64",
    "windows-arm64",
    "linux-x64",
    "linux-arm64",
];
/// The file of a version for a system. The program was called Bez before 1.5.0.
pub(crate) fn filename(version: &str, platform: &str) -> Option<String> {
    let extension = match platform {
        "macos-arm64" | "macos-x64" => "pkg",
        "windows-x64" | "windows-arm64" => "exe",
        "linux-x64" | "linux-arm64" => "tar.gz",
        _ => return None,
    };
    let mut numbers = version.split('.').map(|part| part.parse().unwrap_or(0));
    let release: (u32, u32) = (numbers.next()?, numbers.next()?);
    let name = if release >= (1, 5) || extension == "tar.gz" {
        "BezVPN"
    } else {
        "Bez"
    };
    Some(format!("{name}-{version}-{platform}.{extension}"))
}

fn receipt_matches(
    r: &serde_json::Value,
    version: &str,
    platform: &str,
    name: &str,
    size: u64,
) -> bool {
    r["schema"] == "bez.desktop.installer.v1"
        && r["version"] == version
        && r["platform"] == platform
        && r["file"] == name
        && r["size"] == size
        && r["sourceCommit"].as_str().is_some_and(|s| {
            s.len() == 40
                && s.bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        })
}

/// Whether the package lies here with its receipt. Its content is checked only when
/// it is given out: a page must not read hundreds of megabytes to show a button.
pub(crate) async fn published(c: &Catalog, platform: &str) -> bool {
    match filename(&c.version, platform) {
        Some(name) => described(c, platform, &name).await.is_ok(),
        None => false,
    }
}

async fn described(
    c: &Catalog,
    platform: &str,
    name: &str,
) -> io::Result<(File, u64, serde_json::Value)> {
    let receipt = File::open(c.root.join(format!("{name}.json"))).await?;
    let file = File::open(c.root.join(name)).await?;
    let info = file.metadata().await?;
    let meta = receipt.metadata().await?;
    if !info.is_file() || !meta.is_file() || meta.len() > 8192 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut data = Vec::new();
    receipt.take(8193).read_to_end(&mut data).await?;
    if data.len() > 8192 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let r = serde_json::from_slice(&data)?;
    if !receipt_matches(&r, &c.version, platform, name, info.len()) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok((file, info.len(), r))
}

pub(crate) async fn verified(c: &Catalog, platform: &str, name: &str) -> io::Result<(File, u64)> {
    let (mut file, size, r) = described(c, platform, name).await?;
    let mut hash = Sha256::new();
    let mut buf = vec![0; 128 * 1024];
    loop {
        let n = file.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        hash.update(&buf[..n]);
    }
    if r["sha256"] != format!("{:x}", hash.finalize()) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    file.rewind().await?;
    Ok((file, size))
}

async fn download(State(c): State<Catalog>, Path(platform): Path<String>) -> Response {
    let Some(name) = filename(&c.version, &platform) else {
        return (StatusCode::NOT_FOUND, "Unknown platform").into_response();
    };
    serve(&c, &platform, &name).await.unwrap_or_else(|| {
        (
            StatusCode::NOT_FOUND,
            "Installer not published for this version",
        )
            .into_response()
    })
}

/// The package under the name that the browser saves it with.
pub(crate) async fn serve(c: &Catalog, platform: &str, name: &str) -> Option<Response> {
    let (file, size) = verified(c, platform, &filename(&c.version, platform)?)
        .await
        .ok()?;
    let chunks = stream::try_unfold(file, |mut file| async move {
        let mut data = Vec::with_capacity(128 * 1024);
        let n = file.read_buf(&mut data).await?;
        Ok::<_, io::Error>((n != 0).then_some((data, file)))
    });
    let answer = Response::builder()
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(header::CONTENT_LENGTH, size)
        .header(
            header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"{name}\""),
        )
        .header(header::CACHE_CONTROL, "private, no-store")
        .header(header::REFERRER_POLICY, "no-referrer")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .body(Body::from_stream(chunks))
        .expect("validated package headers");
    Some(answer)
}

#[cfg(test)]
mod tests {
    // Protects: the site looks for exactly the file that a release has.
    use super::filename;

    #[test]
    fn a_version_is_called_bezvpn_since_1_5() {
        for (version, platform, name) in [
            ("1.4.5", "windows-x64", "Bez-1.4.5-windows-x64.exe"),
            ("1.5.0", "windows-x64", "BezVPN-1.5.0-windows-x64.exe"),
            ("1.10.0", "macos-arm64", "BezVPN-1.10.0-macos-arm64.pkg"),
            ("2.0.0", "linux-arm64", "BezVPN-2.0.0-linux-arm64.tar.gz"),
        ] {
            assert_eq!(filename(version, platform).as_deref(), Some(name));
        }
        assert_eq!(filename("1.5.0", "amiga"), None);
    }
}

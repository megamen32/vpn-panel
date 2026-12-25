//! The shared installer is public. Do not mount authenticated installation,
//! activation, or credential-bearing personal downloads through this router.

use crate::installer_publication::{
    ApprovedInstallerDirectory, InstallerPlatform, VerifiedInstaller,
};
use axum::{
    body::{Body, Bytes},
    extract::{Path, State},
    http::{header, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Router,
};
use futures_util::stream;
use std::{io, sync::Arc};
use tokio::{fs::File, io::AsyncReadExt};

const CHUNK_BYTES: usize = 64 * 1024;

pub fn public_installer_downloads(approved: ApprovedInstallerDirectory) -> Router {
    Router::new()
        .route("/install/bez-package/:platform", get(download))
        .with_state(Arc::new(approved))
}

async fn download(
    Path(platform): Path<String>,
    State(approved): State<Arc<ApprovedInstallerDirectory>>,
) -> Response {
    let Some(platform) = InstallerPlatform::parse(&platform) else {
        return (StatusCode::NOT_FOUND, "Unknown platform").into_response();
    };
    let verified = tokio::task::spawn_blocking(move || approved.open_verified(platform))
        .await
        .ok()
        .flatten();
    let Some(verified) = verified else {
        return (
            StatusCode::NOT_FOUND,
            "Installer not published for this version",
        )
            .into_response();
    };
    installer_response(verified)
}

fn installer_response(verified: VerifiedInstaller) -> Response {
    let VerifiedInstaller {
        file,
        filename,
        size,
    } = verified;
    // Read the same checked descriptor, bounded by the verified byte count.
    // Unknown HTTP body size hint preserves legacy chunked GET/no length HEAD.
    let stream = stream::try_unfold(File::from_std(file).take(size), |mut file| async move {
        if file.limit() == 0 {
            return Ok(None);
        }
        let length = usize::try_from(file.limit().min(CHUNK_BYTES as u64)).expect("bounded chunk");
        let mut bytes = vec![0; length];
        let read = file.read(&mut bytes).await?;
        if read == 0 {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
        bytes.truncate(read);
        Ok(Some((Bytes::from(bytes), file)))
    });
    let mut response = Body::from_stream(stream).into_response();
    let headers = response.headers_mut();
    let attachment = HeaderValue::from_str(&format!("attachment; filename=\"{filename}\""))
        .expect("validated static platform and version filename");
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    headers.insert(header::CONTENT_DISPOSITION, attachment);
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response
}

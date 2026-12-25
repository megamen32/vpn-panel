//! Published versions of BezVPN, laid out by `bez-release-sign pack`. Anybody
//! may take them: they are signed, and the same files lie in the public release.
use axum::{
    body::Body,
    extract::{Path, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Json, Router,
};
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::PathBuf,
    sync::Arc,
};
use tokio::sync::Semaphore;

const LARGEST_LIST: u64 = 64 * 1024;
const LARGEST_FILE: u64 = 256 * 1024 * 1024;

struct Published {
    root: PathBuf,
    workers: Arc<Semaphore>,
}
type Shared = Arc<Published>;

pub fn configure(app: Router) -> Router {
    match std::env::var_os("BEZ_RELEASES_DIR").filter(|root| !root.is_empty()) {
        Some(root) => app.merge(routes(root.into())),
        None => app,
    }
}
fn routes(root: PathBuf) -> Router {
    Router::new()
        .route("/install/bezvpn/:platform/:list", get(list))
        .route("/install/bezvpn/files/:sum", get(file))
        .with_state(Arc::new(Published {
            root,
            workers: Arc::new(Semaphore::new(4)),
        }))
}
fn absent() -> Response {
    let error = Json(serde_json::json!({"error": "not published"}));
    let headers = [(header::CACHE_CONTROL, "no-store")];
    (StatusCode::NOT_FOUND, headers, error).into_response()
}
/// Where an interrupted download goes on from: `bytes=N-`, nothing else.
fn continued_from(range: &str) -> Option<u64> {
    let start = range.strip_prefix("bytes=")?.strip_suffix('-')?;
    let plain = !start.is_empty() && start.bytes().all(|letter| letter.is_ascii_digit());
    plain.then(|| start.parse().ok()).flatten()
}
/// The file from `start`, and its whole size.
fn read(path: PathBuf, start: u64, limit: u64) -> Option<(u64, u64, Vec<u8>)> {
    let meta = path.symlink_metadata().ok()?;
    if !meta.is_file() || meta.len() > limit {
        return None;
    }
    let start = if start < meta.len() { start } else { 0 };
    let mut bytes = Vec::with_capacity((meta.len() - start) as usize);
    let mut file = File::open(path).ok()?;
    file.seek(SeekFrom::Start(start)).ok()?;
    file.take(limit).read_to_end(&mut bytes).ok()?;
    (start + bytes.len() as u64 == meta.len()).then_some((start, meta.len(), bytes))
}
async fn send(
    published: Shared,
    path: PathBuf,
    start: u64,
    limit: u64,
    kind: &'static str,
    kept: &'static str,
) -> Response {
    let Ok(permit) = published.workers.clone().acquire_owned().await else {
        return absent();
    };
    let found = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        read(path, start, limit)
    })
    .await;
    let Ok(Some((start, size, bytes))) = found else {
        return absent();
    };
    let answer = Response::builder()
        .header(header::CONTENT_TYPE, kind)
        .header(header::CACHE_CONTROL, kept)
        .header(header::ACCEPT_RANGES, "bytes")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff");
    let answer = if start > 0 {
        let range = format!("bytes {start}-{}/{size}", size - 1);
        answer
            .status(StatusCode::PARTIAL_CONTENT)
            .header(header::CONTENT_RANGE, range)
    } else {
        answer
    };
    answer.body(Body::from(bytes)).unwrap_or_else(|_| absent())
}
async fn list(
    State(published): State<Shared>,
    Path((platform, list)): Path<(String, String)>,
) -> Response {
    let kind = match list.as_str() {
        "release.json" => "application/json",
        "release.sig" => "text/plain",
        _ => return absent(),
    };
    if !crate::runtime::supported(&platform) {
        return absent();
    }
    let path = published.root.join(platform).join(list);
    send(published, path, 0, LARGEST_LIST, kind, "no-store").await
}
async fn file(
    State(published): State<Shared>,
    headers: HeaderMap,
    Path(sum): Path<String>,
) -> Response {
    if !crate::runtime::hex_id(&sum, 64) {
        return absent();
    }
    let start = headers
        .get(header::RANGE)
        .and_then(|range| continued_from(range.to_str().ok()?))
        .unwrap_or(0);
    let path = published.root.join("files").join(sum);
    let kept = "public, max-age=31536000, immutable";
    let kind = "application/octet-stream";
    send(published, path, start, LARGEST_FILE, kind, kept).await
}

#[cfg(test)]
mod tests {
    // Protects: a published version is open to everybody, an interrupted
    // download goes on, nothing outside the published folder can be asked for.
    use super::*;
    use axum::{body::to_bytes, http::Request};
    use tower::ServiceExt;

    #[tokio::test]
    async fn a_published_version_is_given_as_it_lies() {
        let root = std::env::temp_dir().join(format!("bez-releases-{}", std::process::id()));
        let sum = "a".repeat(64);
        for folder in ["linux-x64", "files"] {
            std::fs::create_dir_all(root.join(folder)).unwrap();
        }
        std::fs::write(root.join("linux-x64/release.json"), "{ }\n").unwrap();
        std::fs::write(root.join("linux-x64/secret"), "secret").unwrap();
        std::fs::write(root.join("files").join(&sum), "0123456789").unwrap();
        let app = routes(root.clone());
        let ask = |path: String, range: &'static str| {
            let app = app.clone();
            async move {
                let request = Request::get(format!("/install/bezvpn/{path}"))
                    .header("range", range)
                    .body(Body::empty())
                    .unwrap();
                let answer = app.oneshot(request).await.unwrap();
                let status = answer.status().as_u16();
                let range = answer.headers().get("content-range").cloned();
                let body = to_bytes(answer.into_body(), 100).await.unwrap();
                (status, range.map(|r| r.to_str().unwrap().to_owned()), body)
            }
        };
        let file = format!("files/{sum}");
        assert_eq!(
            ask("linux-x64/release.json".into(), "").await,
            (200, None, "{ }\n".into())
        );
        assert_eq!(
            ask(file.clone(), "").await,
            (200, None, "0123456789".into())
        );
        assert_eq!(
            ask(file, "bytes=4-").await,
            (206, Some("bytes 4-9/10".into()), "456789".into())
        );
        for path in [
            "linux-x64/secret".into(),
            "linux-x64/release.sig".into(),
            "unknown/release.json".into(),
            format!("files/{}", "b".repeat(64)),
            "files/..%2Flinux-x64%2Fsecret".into(),
        ] {
            assert_eq!(ask(path, "").await.0, 404);
        }
        std::fs::remove_dir_all(root).unwrap();
    }
}

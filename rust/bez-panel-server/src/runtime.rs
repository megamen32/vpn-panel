use axum::{
    extract::{Path, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Json, Router,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use std::{
    collections::BTreeMap,
    io::Read,
    path::{Path as FsPath, PathBuf},
    sync::Arc,
};
use subtle::ConstantTimeEq;
use tokio::sync::Semaphore;

const NAMES: [&str; 4] = ["bez", "bez-tray", "bez-native-xray", "bez-native-dns"];
const MAX: u64 = 128 * 1024 * 1024;

#[derive(Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Artifact {
    sha256: String,
    bytes: u64,
}

#[derive(Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Manifest {
    schema: String,
    source_commit: String,
    version: String,
    platform: String,
    artifacts: BTreeMap<String, Artifact>,
}

pub(crate) fn hex_id(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
pub(crate) fn supported(platform: &str) -> bool {
    matches!(
        platform,
        "macos-arm64" | "macos-x64" | "linux-arm64" | "linux-x64" | "windows-arm64" | "windows-x64"
    )
}
fn valid(m: &Manifest, platform: &str) -> bool {
    m.schema == "bez.runtime.v1"
        && m.platform == platform
        && hex_id(&m.source_commit, 40)
        && m.version.split('.').count() == 3
        && m.version
            .split('.')
            .all(|v| (1..=10).contains(&v.len()) && v.bytes().all(|b| b.is_ascii_digit()))
        && m.artifacts.len() == 4
        && NAMES.iter().all(|name| {
            m.artifacts
                .get(*name)
                .is_some_and(|a| hex_id(&a.sha256, 64) && (1..=MAX).contains(&a.bytes))
        })
}
fn bounded(path: &FsPath, limit: u64) -> Option<Vec<u8>> {
    let meta = path.symlink_metadata().ok()?;
    if !meta.is_file() || !(1..=limit).contains(&meta.len()) {
        return None;
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    std::fs::File::open(path)
        .ok()?
        .take(limit + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    (bytes.len() as u64 == meta.len()).then_some(bytes)
}
fn receipt(path: &FsPath, platform: &str) -> Option<Manifest> {
    let m = serde_json::from_slice(&bounded(path, 16384)?).ok()?;
    valid(&m, platform).then_some(m)
}
fn verified(
    root: &FsPath,
    platform: &str,
    request: Option<(&str, &str)>,
) -> Option<(Manifest, Option<Vec<u8>>)> {
    let base = root.join(platform);
    if !root.symlink_metadata().ok()?.is_dir() || !base.symlink_metadata().ok()?.is_dir() {
        return None;
    }
    let current = match request {
        None => Some(receipt(&base.join("current.json"), platform)?),
        Some(_) => None,
    };
    let revision = request
        .map(|(rev, _)| rev)
        .or_else(|| current.as_ref().map(|m| m.source_commit.as_str()))?;
    let dir = base.join(revision);
    if !dir.symlink_metadata().ok()?.is_dir() {
        return None;
    }
    let m = receipt(&dir.join("runtime-manifest.json"), platform)?;
    if m.source_commit != revision || current.as_ref().is_some_and(|c| c != &m) {
        return None;
    }
    let data = NAMES.into_iter().try_fold(None, |selected, name| {
        let expected = m.artifacts.get(name)?;
        let suffix = if platform.starts_with("windows-") {
            ".exe"
        } else {
            ""
        };
        let bytes = bounded(&dir.join(format!("{name}{suffix}")), expected.bytes)?;
        if bytes.len() as u64 != expected.bytes
            || hex::encode(Sha256::digest(&bytes)) != expected.sha256
        {
            return None;
        }
        Some(if request.is_some_and(|(_, file)| file == name) {
            Some(bytes)
        } else {
            selected
        })
    })?;
    Some((m, data))
}

struct Catalog {
    db: PgPool,
    root: PathBuf,
    token: Option<String>,
    workers: Arc<Semaphore>,
}
type Shared = Arc<Catalog>;

pub fn configure(app: Router, db: PgPool) -> Router {
    let Some(root) = std::env::var_os("BEZ_NATIVE_RUNTIMES_DIR").filter(|r| !r.is_empty()) else {
        return app;
    };
    let catalog = Arc::new(Catalog {
        db,
        root: root.into(),
        token: std::env::var("MACOS_CONFIG_TOKEN").ok(),
        workers: Arc::new(Semaphore::new(2)),
    });
    app.merge(
        Router::new()
            .route(
                "/install/bez/runtime/:platform/manifest.json",
                get(manifest),
            )
            .route(
                "/install/bez/runtime/:platform/:commit/:name",
                get(artifact),
            )
            .with_state(catalog),
    )
}
pub(crate) fn bearer(headers: &HeaderMap) -> Option<&str> {
    let (scheme, token) = headers
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .split_once([' ', '\t'])?;
    let token = token.trim_start();
    (scheme.eq_ignore_ascii_case("bearer") && !token.is_empty()).then_some(token)
}
async fn authorized(c: &Catalog, headers: &HeaderMap) -> Result<bool, sqlx::Error> {
    let Some(token) = bearer(headers) else {
        return Ok(false);
    };
    if c.token
        .as_ref()
        .is_some_and(|t| bool::from(t.as_bytes().ct_eq(token.as_bytes())))
    {
        return Ok(true);
    }
    sqlx::query_scalar("UPDATE subscription_tokens st SET last_used_at=now() FROM vpn_clients vc JOIN accounts a ON a.id=vc.account_id WHERE st.token=$1 AND st.client_id=vc.id AND st.enabled AND vc.enabled AND a.enabled RETURNING true")
        .bind(token).fetch_optional(&c.db).await.map(|r|r.unwrap_or(false))
}
fn error(status: StatusCode, message: &str) -> Response {
    (status, Json(serde_json::json!({"error":message}))).into_response()
}
async fn serve(
    c: Shared,
    h: HeaderMap,
    platform: String,
    request: Option<(String, String)>,
) -> Response {
    match authorized(&c, &h).await {
        Ok(true) => (),
        Ok(false) => return error(StatusCode::UNAUTHORIZED, "unauthorized"),
        Err(_) => return error(StatusCode::SERVICE_UNAVAILABLE, "database unavailable"),
    }
    let file = request.is_some();
    if !supported(&platform)
        || request
            .as_ref()
            .is_some_and(|(rev, name)| !hex_id(rev, 40) || !NAMES.contains(&name.as_str()))
    {
        return error(
            StatusCode::NOT_FOUND,
            if file {
                "unknown runtime artifact"
            } else {
                "unknown runtime platform"
            },
        );
    }
    let unavailable = || {
        error(
            StatusCode::SERVICE_UNAVAILABLE,
            if file {
                "verified native artifact is unavailable"
            } else {
                "complete native runtime is not published"
            },
        )
    };
    let Ok(permit) = c.workers.clone().acquire_owned().await else {
        return unavailable();
    };
    let result = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let (m, bytes) = verified(
            &c.root,
            &platform,
            request.as_ref().map(|(a, b)| (a.as_str(), b.as_str())),
        )?;
        Some(match request {
            None => Json(m).into_response(),
            Some((_, name)) => (
                [
                    ("x-bez-source-commit", m.source_commit.as_str()),
                    ("x-content-sha256", m.artifacts.get(&name)?.sha256.as_str()),
                    ("content-type", "application/octet-stream"),
                ],
                bytes?,
            )
                .into_response(),
        })
    })
    .await;
    result.ok().flatten().unwrap_or_else(unavailable)
}
fn private(response: Response) -> Response {
    (
        [
            ("cache-control", "private, no-store"),
            ("x-content-type-options", "nosniff"),
        ],
        response,
    )
        .into_response()
}
async fn manifest(State(c): State<Shared>, h: HeaderMap, Path(platform): Path<String>) -> Response {
    private(serve(c, h, platform, None).await)
}
async fn artifact(
    State(c): State<Shared>,
    h: HeaderMap,
    Path((platform, rev, name)): Path<(String, String, String)>,
) -> Response {
    private(serve(c, h, platform, Some((rev, name))).await)
}

use axum::{
    extract::{Path, RawQuery, State},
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
const CURRENT: &str = "current.json";
const BRIDGE: &str = "bridge.json";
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
/// What to give: the version of this pointer, or one program of a version.
#[derive(Clone, Copy)]
enum Wanted<'a> {
    Version(&'a str),
    Program(&'a str, &'a str),
}
/// The pointer to the version that this client can install. A Mac before 1.4.5
/// cannot install a version with other root programs, so it gets 1.4.5 first,
/// and since 1.4.5 a client says which version asks.
/// REMOVE_AFTER(2027-06-30)
fn pointer(platform: &str, query: Option<&str>, bridge: bool) -> &'static str {
    let says = query
        .unwrap_or_default()
        .split('&')
        .any(|part| part.starts_with("from="));
    if bridge && platform.starts_with("macos-") && !says {
        BRIDGE
    } else {
        CURRENT
    }
}
fn verified(root: &FsPath, platform: &str, request: Wanted) -> Option<(Manifest, Option<Vec<u8>>)> {
    let base = root.join(platform);
    if !root.symlink_metadata().ok()?.is_dir() || !base.symlink_metadata().ok()?.is_dir() {
        return None;
    }
    let (current, wanted) = match request {
        Wanted::Version(pointer) => (Some(receipt(&base.join(pointer), platform)?), None),
        Wanted::Program(revision, name) => (None, Some((revision, name))),
    };
    let revision = wanted
        .map(|(revision, _)| revision)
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
        Some(if wanted.is_some_and(|(_, file)| file == name) {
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
    query: Option<String>,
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
        let bridge = c
            .root
            .join(&platform)
            .join(BRIDGE)
            .symlink_metadata()
            .is_ok();
        let wanted = match &request {
            None => Wanted::Version(pointer(&platform, query.as_deref(), bridge)),
            Some((revision, name)) => Wanted::Program(revision, name),
        };
        let (m, bytes) = verified(&c.root, &platform, wanted)?;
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
async fn manifest(
    State(c): State<Shared>,
    h: HeaderMap,
    Path(platform): Path<String>,
    RawQuery(query): RawQuery,
) -> Response {
    private(serve(c, h, platform, query, None).await)
}
async fn artifact(
    State(c): State<Shared>,
    h: HeaderMap,
    Path((platform, rev, name)): Path<(String, String, String)>,
) -> Response {
    private(serve(c, h, platform, None, Some((rev, name))).await)
}

#[cfg(test)]
mod tests {
    // Protects: a Mac that cannot install the newest version by its button is
    // never shown it, and nobody else is held back.
    use super::*;

    #[test]
    fn only_a_mac_that_does_not_say_its_version_gets_the_step_between() {
        for mac in ["macos-arm64", "macos-x64"] {
            assert_eq!(pointer(mac, None, true), BRIDGE);
            assert_eq!(pointer(mac, Some(""), true), BRIDGE);
            assert_eq!(pointer(mac, Some("x=from=1.4.5"), true), BRIDGE);
            assert_eq!(pointer(mac, Some("from=1.4.5"), true), CURRENT);
            assert_eq!(pointer(mac, None, false), CURRENT);
        }
        assert_eq!(pointer("windows-x64", None, true), CURRENT);
        assert_eq!(pointer("linux-x64", None, true), CURRENT);
    }
}

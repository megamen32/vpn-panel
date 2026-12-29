use super::{sid, Store, UNAVAILABLE};
#[path = "support.rs"]
mod support;
use crate::{
    packages::{filename, verified, Catalog, PLATFORMS},
    runtime::bearer,
};
use axum::{
    extract::{DefaultBodyLimit, FromRequest, Path, Query, Request, State},
    http::{header, HeaderMap, Method, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Form, Json, Router,
};
use bez_panel_server::session_admission::{read_session, Role, SessionIssuer};
use bez_panel_server::transition::{self, TOKEN};
use hmac::{Hmac, Mac};
use serde::Deserialize;
use serde_json::json;
use sha2::Sha256;
use std::{
    io::{Cursor, Write},
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Instant, SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;
use tokio::sync::Semaphore;
#[path = "connect.rs"]
mod connect;
#[path = "device_report.rs"]
mod device_report;
#[path = "invites.rs"]
mod invites;
#[path = "network_hints.rs"]
mod network_hints;
#[path = "profiles.rs"]
mod profiles;

struct Config {
    fixed_login: Option<String>,
    store: Store,
    base: String,
    geo: PathBuf,
    templates: PathBuf,
    packages: Catalog,
    attempts: Mutex<(Instant, usize)>,
    packaging: Arc<Semaphore>,
}
type Shared = Arc<Config>;
type Reply = Result<Response, StatusCode>;
const TTL: u64 = 72 * 3600;
const DENIED: &str =
    "The installer needs your personal token. Take the install command from your account page.";

pub(super) fn routes(store: Store, geo: PathBuf, base: String) -> std::io::Result<Router> {
    let Some(dir) = std::env::var_os("BEZ_BOOTSTRAP_DIR") else {
        return Ok(Router::new());
    };
    let version = std::env::var("BEZ_CLIENT_VERSION")
        .map_err(|_| std::io::Error::other("missing client version"))?;
    let root = PathBuf::from(
        std::env::var_os("BEZ_DESKTOP_INSTALLERS_DIR")
            .ok_or_else(|| std::io::Error::other("missing installer catalog"))?,
    )
    .join(&version);
    let templates = PathBuf::from(dir).join(&version);
    let cfg = Arc::new(Config {
        fixed_login: std::env::var("BEZ_FIXED_CLIENT_LOGIN").ok(),
        store,
        geo,
        base,
        templates,
        packages: Catalog { root, version },
        attempts: Mutex::new((Instant::now(), 0)),
        packaging: Arc::new(Semaphore::new(2)),
    });
    Ok(Router::new()
        .route(
            "/install/bez-activate",
            post(activate).layer(DefaultBodyLimit::max(8192)),
        )
        .route(
            "/api/user/bez-installer/:platform/:account",
            post(personal).layer(DefaultBodyLimit::max(4096)),
        )
        .route("/api/user/client-geo/:name", get(geo_file))
        .route(
            "/api/user/bez-device-status",
            post(support::client).layer(DefaultBodyLimit::max(8192)),
        )
        .route(
            "/api/user/bez-support/poll",
            post(support::client).layer(DefaultBodyLimit::max(4096)),
        )
        .route(
            "/api/user/bez-support/revoke",
            post(support::client).layer(DefaultBodyLimit::max(1024)),
        )
        .route(
            "/api/admin/users/:id/bez-support/:device",
            post(support::admin).layer(DefaultBodyLimit::max(1024)),
        )
        .route("/sub/:token/qr", get(profiles::qr))
        .route("/sub/:token/smart-dns.mobileconfig", get(profiles::mobile))
        .route(
            "/api/user/bez-endpoint-health",
            post(device_report::submit).layer(DefaultBodyLimit::max(16384)),
        )
        .route(
            "/api/user/bez-network-hints",
            post(network_hints::exchange).layer(DefaultBodyLimit::max(32768)),
        )
        .route("/install/bez/version", get(install))
        .route("/install/bez", get(install))
        .route("/install/bez-windows", get(install))
        .route("/install/macos.sh", get(install))
        .route("/install/masha-macos.sh", get(install))
        .route("/install/mac-hosts.sh", get(install))
        .merge(connect::routes())
        .merge(invites::routes())
        .with_state(cfg)
        .layer(axum::middleware::map_response(no_store)))
}
pub(super) async fn no_store(mut response: Response) -> Response {
    response
        .headers_mut()
        .entry(header::CACHE_CONTROL)
        .or_insert(axum::http::HeaderValue::from_static("no-store"));
    response
}
fn private(body: impl IntoResponse) -> Response {
    (
        [
            ("cache-control", "private, no-store"),
            ("referrer-policy", "no-referrer"),
            ("x-content-type-options", "nosniff"),
        ],
        body,
    )
        .into_response()
}
fn now() -> Result<u64, StatusCode> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|t| t.as_secs())
        .map_err(|_| UNAVAILABLE)
}
fn prefix(mac: bool) -> &'static str {
    if mac {
        "bezmac1"
    } else {
        "bezwin1"
    }
}
fn signature(mac: bool, key: &str, payload: &str) -> Hmac<Sha256> {
    let mut h = Hmac::<Sha256>::new_from_slice(key.as_bytes())
        .expect("HMAC supports arbitrary key lengths");
    h.update(if mac {
        b"vpn-panel/macOS/install/GET:/install/bez/v1\0"
    } else {
        b"vpn-panel/windows/install/GET:/install/bez-windows/v1\0"
    });
    h.update(payload.as_bytes());
    h
}
fn issue(c: &Config, mac: bool, id: i64, token: &str) -> Result<String, StatusCode> {
    issue_for(&c.store, mac, id, token)
}
pub(super) fn issue_for(
    store: &Store,
    mac: bool,
    id: i64,
    token: &str,
) -> Result<String, StatusCode> {
    Ok(grant(mac, id, token, now()?, &store.new_session_token(16)?))
}
fn grant(mac: bool, id: i64, token: &str, issued: u64, nonce: &str) -> String {
    let payload = format!("{id}.{}.{nonce}", issued + TTL);
    format!(
        "{}.{payload}.{}",
        prefix(mac),
        hex::encode(signature(mac, token, &payload).finalize().into_bytes())
    )
}
fn parse_grant(raw: &str, mac: bool, now: u64) -> Option<(i64, &str, Vec<u8>)> {
    if raw.len() > 128 {
        return None;
    }
    let (p, rest) = raw.split_once('.')?;
    let (payload, digest) = rest.rsplit_once('.')?;
    let (owner, tail) = payload.split_once('.')?;
    let (expiry, nonce) = tail.split_once('.')?;
    let id = owner.parse::<i64>().ok()?;
    let until = expiry.parse::<u64>().ok()?;
    if p != prefix(mac)
        || id <= 0
        || owner != id.to_string()
        || expiry != until.to_string()
        || expiry.len() > 10
        || until <= now
        || until - now > TTL
        || nonce.len() != 22
        || !safe_token(nonce)
        || digest.len() != 64
        || digest != digest.to_ascii_lowercase()
    {
        return None;
    }
    Some((id, payload, hex::decode(digest).ok()?))
}
fn safe_token(t: &str) -> bool {
    !t.is_empty()
        && t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
}
async fn owner(c: &Config, id: i64) -> Result<Option<(String, String)>, StatusCode> {
    sqlx::query_as("SELECT a.login,s.token FROM accounts a JOIN vpn_clients v ON v.account_id=a.id JOIN subscription_tokens s ON s.client_id=v.id
       WHERE a.id=$1 AND a.role='user' AND a.enabled AND v.enabled AND s.enabled AND s.token<>'' ORDER BY s.created_at DESC LIMIT 1")
        .bind(id).fetch_optional(&c.store.db).await.map_err(|_|UNAVAILABLE)
}
async fn redeem(c: &Config, raw: &str, mac: bool) -> Result<Option<String>, StatusCode> {
    let Some((id, payload, digest)) = parse_grant(raw, mac, now()?) else {
        return Ok(None);
    };
    let Some((_, key)) = owner(c, id).await? else {
        return Ok(None);
    };
    if signature(mac, &key, payload).verify_slice(&digest).is_err() {
        return Ok(None);
    }
    let matched = subscription(&c.store, &key).await? == Some(id);
    Ok(matched.then_some(key))
}
async fn subscription(store: &Store, token: &str) -> Result<Option<i64>, StatusCode> {
    sqlx::query_scalar("UPDATE subscription_tokens s SET last_used_at=now() FROM vpn_clients v JOIN accounts a ON a.id=v.account_id WHERE s.token=$1 AND s.client_id=v.id AND s.enabled AND v.enabled AND a.enabled RETURNING a.id")
        .bind(token).fetch_optional(&store.db).await.map_err(|_|UNAVAILABLE)
}
async fn valid(c: &Config, token: &str) -> Result<bool, StatusCode> {
    Ok(!token.is_empty()
        && (c
            .store
            .mac_key
            .as_ref()
            .is_some_and(|key| bool::from(key.as_bytes().ct_eq(token.as_bytes())))
            || subscription(&c.store, token).await?.is_some()))
}
async fn geo_file(State(c): State<Shared>, Path(name): Path<String>, headers: HeaderMap) -> Reply {
    if bez_panel_server::known_geo(&name) && !valid(&c, bearer(&headers).unwrap_or("")).await? {
        return Ok((
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Bearer realm=\"BezVPN\"")],
            Json(json!({"error":"unauthorized"})),
        )
            .into_response());
    }
    let response = bez_panel_server::geo_asset(&c.geo, &name).await;
    Ok(([(header::CACHE_CONTROL, "no-store")], response).into_response())
}
#[derive(Deserialize)]
struct Options {
    token: Option<String>,
    format: Option<String>,
}
async fn install(State(c): State<Shared>, Query(q): Query<Options>, req: Request) -> Reply {
    let path = req.uri().path();
    let legacy = matches!(path, "/install/macos.sh" | "/install/masha-macos.sh");
    let mac = path != "/install/bez-windows";
    let native = !mac && q.format.as_deref() == Some("native");
    let supplied = q
        .token
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .or_else(|| bearer(req.headers()))
        .unwrap_or("");
    let token = if legacy {
        let Some(t) = q.token.filter(|s| !s.is_empty()) else {
            return Ok((
                StatusCode::BAD_REQUEST,
                Json(json!({"error":"token is required"})),
            )
                .into_response());
        };
        if subscription(&c.store, &t).await?.is_none() {
            return Ok((
                StatusCode::NOT_FOUND,
                Json(json!({"error":"installer not found"})),
            )
                .into_response());
        }
        Some(t)
    } else if path == "/install/mac-hosts.sh" {
        Some(String::new())
    } else if native && q.token.is_some() {
        None
    } else if path != "/install/bez/version" && supplied.starts_with(prefix(mac)) {
        if q.token.is_some() || (mac && req.method() != Method::GET) {
            None
        } else {
            redeem(&c, supplied, mac).await?
        }
    } else {
        valid(&c, supplied).await?.then(|| supplied.to_owned())
    };
    if path == "/install/bez/version" {
        return Ok(if token.is_some() {
            Json(json!({"version":c.packages.version})).into_response()
        } else {
            (
                StatusCode::UNAUTHORIZED,
                Json(json!({"error":"unauthorized"})),
            )
                .into_response()
        });
    }
    let Some(token) = token else {
        return Ok((StatusCode::UNAUTHORIZED, DENIED).into_response());
    };
    if native {
        return Ok(private(Json(provision(&c, &token))));
    }
    let name = match path {
        "/install/mac-hosts.sh" => "mac-hosts.sh",
        "/install/bez" => "bez",
        "/install/bez-windows" => "bez-windows",
        _ => "macos.sh",
    };
    let script = match transition::script(name, &c.packages.version, &c.base) {
        Some(script) => script,
        // Since 1.5.0 only the addresses for `hosts` still lie in the folder.
        None if transition::script("bez", &c.packages.version, "").is_some() => {
            let shared = c.templates.with_file_name(name);
            tokio::fs::read_to_string(shared)
                .await
                .map_err(|_| UNAVAILABLE)?
        }
        None => tokio::fs::read_to_string(c.templates.join(name))
            .await
            .map_err(|_| UNAVAILABLE)?,
    };
    if name != "mac-hosts.sh" && (!script.contains(TOKEN) || !safe_token(&token)) {
        return Err(UNAVAILABLE);
    }
    Ok(script.replace(TOKEN, &token).into_response())
}
/// What an installed client needs of an account.
fn provision(c: &Config, token: &str) -> serde_json::Value {
    json!({"schema":"bez.native.provision.v1","version":c.packages.version,"baseUrl":c.base.trim_end_matches('/'),"configToken":token})
}
/// Installers that still ask for a grant. Linux signs in with an invitation only.
fn takes_a_grant(platform: &str) -> bool {
    !platform.starts_with("linux") && PLATFORMS.contains(&platform)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Activation {
    login: String,
    password: String,
    platform: String,
}
fn next_attempt((start, count): (Instant, usize), now: Instant) -> Option<(Instant, usize)> {
    if now.duration_since(start).as_secs() >= 60 {
        Some((now, 1))
    } else if count < 12 {
        Some((start, count + 1))
    } else {
        None
    }
}
async fn activate(State(c): State<Shared>, req: Request) -> Reply {
    let input = if req
        .headers()
        .get(header::CONTENT_TYPE)
        .is_some_and(|v| v.as_bytes().starts_with(b"application/json"))
    {
        Json::<Activation>::from_request(req, &())
            .await
            .ok()
            .map(|v| v.0)
    } else {
        Form::<Activation>::from_request(req, &())
            .await
            .ok()
            .map(|v| v.0)
    };
    let Some(data) = input.filter(|d| {
        (1..=128).contains(&d.login.encode_utf16().count())
            && (1..=1024).contains(&d.password.encode_utf16().count())
            && (takes_a_grant(&d.platform) || d.platform == "client")
    }) else {
        return Ok(private((
            StatusCode::BAD_REQUEST,
            Json(json!({"error":"Invalid credentials or platform"})),
        )));
    };
    let busy = || {
        private((
            StatusCode::TOO_MANY_REQUESTS,
            [(header::RETRY_AFTER, "60")],
            Json(json!({"error":"Try again later"})),
        ))
    };
    {
        let mut state = c.attempts.lock().map_err(|_| UNAVAILABLE)?;
        let Some(next) = next_attempt(*state, Instant::now()) else {
            return Ok(busy());
        };
        *state = next;
    }
    let denied = || {
        private((
            StatusCode::UNAUTHORIZED,
            Json(json!({"error":"Incorrect login or password, or account unavailable"})),
        ))
    };
    if c.store.workers.available_permits() == 0 {
        return Ok(busy());
    }
    let Some(actor) = c
        .store
        .verify_for_role(&data.login, &data.password, Role::User)
        .await?
    else {
        return Ok(denied());
    };
    let id = actor.account_id.parse().map_err(|_| UNAVAILABLE)?;
    let Some((_, token)) = owner(&c, id).await? else {
        return Ok(denied());
    };
    // An installed client signs in from its own page and needs no installer.
    if data.platform == "client" {
        return Ok(private(Json(provision(&c, &token))));
    }
    Ok(private(Json(
        json!({"platform":data.platform,"version":c.packages.version,"grant":issue(&c,data.platform.starts_with("macos"),id,&token)?}),
    )))
}
async fn personal(
    State(c): State<Shared>,
    Path((platform, account)): Path<(String, String)>,
    headers: HeaderMap,
    _body: axum::body::Bytes,
) -> Reply {
    let Some(name) = filename(&c.packages.version, &platform).filter(|_| takes_a_grant(&platform))
    else {
        return Ok(private((StatusCode::NOT_FOUND, "Unknown platform")));
    };
    if headers.get(header::ORIGIN).and_then(|v| v.to_str().ok())
        != Some(c.base.trim_end_matches('/'))
    {
        return Ok(private((StatusCode::FORBIDDEN, "Origin rejected")));
    }
    let Some(actor) = read_session(&c.store, sid(&headers)).await? else {
        return Ok(private((StatusCode::UNAUTHORIZED, "Sign in first")));
    };
    let account = if account == "self" {
        actor.account_id.clone()
    } else {
        account
    };
    let Some(id) = account.parse::<i64>().ok().filter(|id| {
        *id > 0
            && id.to_string() == account
            && (actor.role == Role::Admin || account == actor.account_id)
    }) else {
        return Ok(private((StatusCode::FORBIDDEN, "Access denied")));
    };
    let Ok(permit) = c.packaging.clone().try_acquire_owned() else {
        return Ok(private((StatusCode::TOO_MANY_REQUESTS, "Try again later")));
    };
    let Ok((file, size)) = verified(&c.packages, &platform, &name).await else {
        return Ok(private((
            StatusCode::NOT_FOUND,
            "Installer not published for this version",
        )));
    };
    let Some((login, token)) = owner(&c, id).await? else {
        return Ok(private((StatusCode::NOT_FOUND, "VPN account unavailable")));
    };
    let mac = platform.starts_with("macos");
    let grant = issue(&c, mac, id, &token)?;
    let activation =
        json!({"grant":grant,"platform":platform,"version":c.packages.version}).to_string() + "\n";
    let mut file = file.into_std().await;
    let zip = tokio::task::spawn_blocking(move || -> std::io::Result<_> {
        let mut archive =
            zip::ZipWriter::new(Cursor::new(Vec::with_capacity(size as usize + 1024)));
        let options =
            zip::write::FileOptions::default().compression_method(zip::CompressionMethod::Stored);
        archive.start_file(name, options)?;
        if std::io::copy(&mut file, &mut archive)? != size {
            return Err(std::io::ErrorKind::InvalidData.into());
        }
        archive.start_file(
            if mac {
                "Activate.bezactivation"
            } else {
                "activation.bezactivation"
            },
            options.unix_permissions(0o600),
        )?;
        archive.write_all(activation.as_bytes())?;
        Ok(axum::body::Bytes::from_owner(Download(
            archive.finish()?.into_inner(),
            permit,
        )))
    })
    .await
    .map_err(|_| UNAVAILABLE)?
    .map_err(|_| UNAVAILABLE)?;
    let label: String = login
        .chars()
        .take(50)
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || "_.-".contains(ch) {
                ch
            } else {
                '_'
            }
        })
        .collect();
    let disposition = format!("attachment; filename=\"BezVPN-{label}-{platform}.zip\"");
    Ok(private((
        [
            (header::CONTENT_TYPE, "application/zip"),
            (header::CONTENT_DISPOSITION, disposition.as_str()),
        ],
        zip,
    )))
}
// Keep the packaging slot until the response bytes have left the server.
struct Download(Vec<u8>, tokio::sync::OwnedSemaphorePermit);
impl AsRef<[u8]> for Download {
    fn as_ref(&self) -> &[u8] {
        let _ = &self.1;
        &self.0
    }
}

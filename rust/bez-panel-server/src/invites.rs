//! Links that sign one device in: who makes them, their page and their files.
use super::{
    header, json, owner, private, read_session, sid, DefaultBodyLimit, HeaderMap, Json, Path,
    Reply, Role, Router, Shared, State, StatusCode, UNAVAILABLE,
};
use crate::packages::{filename, published, serve, PLATFORMS};
use axum::{
    body::Bytes,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use bez_panel_server::{
    invitation::{self, Code, InviteState},
    presentation::phone_links,
};
use rand::{rngs::OsRng, RngCore};

pub(super) fn routes() -> Router<Shared> {
    Router::new()
        .route("/api/user/invite/:account", post(create))
        .route("/join/:code", get(page).post(enter))
        .route("/join/:code/qr", get(qr))
        .route("/join/:code/linux", get(linux))
        .route("/join/:code/phone", post(phone))
        .route("/join/:code/download/:platform", get(download))
        .layer(DefaultBodyLimit::max(1024))
        .layer(axum::middleware::map_response(
            |mut answer: Response| async move {
                answer.headers_mut().insert(
                    "x-robots-tag",
                    axum::http::HeaderValue::from_static("noindex"),
                );
                answer
            },
        ))
}

fn failed(status: StatusCode, error: &str) -> Response {
    private((status, Json(json!({ "error": error }))))
}
fn refused(state: InviteState) -> Response {
    let status = match state {
        InviteState::Used | InviteState::Expired => StatusCode::GONE,
        InviteState::Fresh | InviteState::Unknown => StatusCode::NOT_FOUND,
    };
    private((
        status,
        Json(json!({"error":state.refusal(),"reason":state.name()})),
    ))
}
fn from_us(c: &Shared, headers: &HeaderMap) -> bool {
    headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) == Some(site(c))
}
fn site(c: &Shared) -> &str {
    c.base.trim_end_matches('/')
}
/// A device names itself with a random word and may ask again with it.
fn device(body: &[u8]) -> Option<String> {
    let body: serde_json::Value = serde_json::from_slice(body).ok()?;
    body["device"]
        .as_str()
        .filter(|name| {
            (16..=128).contains(&name.len())
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
        })
        .map(str::to_owned)
}

async fn create(State(c): State<Shared>, Path(account): Path<String>, headers: HeaderMap) -> Reply {
    // Another site must not be able to make a link in the name of who is signed in.
    if !from_us(&c, &headers) {
        return Ok(failed(StatusCode::FORBIDDEN, "Origin rejected"));
    }
    let Some(actor) = read_session(&c.store, sid(&headers)).await? else {
        return Ok(failed(StatusCode::UNAUTHORIZED, "Sign in first"));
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
        return Ok(failed(StatusCode::FORBIDDEN, "Access denied"));
    };
    if owner(&c, id).await?.is_none() {
        return Ok(failed(StatusCode::NOT_FOUND, "VPN account unavailable"));
    }
    let mut random = [0; 16];
    OsRng.try_fill_bytes(&mut random).map_err(|_| UNAVAILABLE)?;
    let code = Code::new(random);
    sqlx::query("DELETE FROM bez_invites WHERE expires_at < now() - interval '30 days'")
        .execute(&c.store.db)
        .await
        .map_err(|_| UNAVAILABLE)?;
    let until: String = sqlx::query_scalar(
        r#"INSERT INTO bez_invites(code_hash, account_id, expires_at) VALUES ($1, $2, now() + make_interval(days => $3))
           RETURNING to_char(expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')"#,
    )
    .bind(code.digest())
    .bind(id)
    .bind(invitation::DAYS)
    .fetch_one(&c.store.db)
    .await
    .map_err(|_| UNAVAILABLE)?;
    Ok(private(Json(
        json!({"link":format!("{}/join/{}",site(&c),code.written()),"expiresAt":until}),
    )))
}

async fn state(c: &Shared, code: Option<&Code>) -> Result<InviteState, StatusCode> {
    let Some(code) = code else {
        return Ok(InviteState::Unknown);
    };
    let row = sqlx::query_as::<_, (bool, bool)>(
        "SELECT used_at IS NOT NULL, expires_at <= now() FROM bez_invites WHERE code_hash=$1",
    )
    .bind(code.digest())
    .fetch_optional(&c.store.db)
    .await
    .map_err(|_| UNAVAILABLE)?;
    Ok(match row {
        None => InviteState::Unknown,
        Some((true, _)) => InviteState::Used,
        Some((_, true)) => InviteState::Expired,
        Some(_) => InviteState::Fresh,
    })
}
/// The subscription of a code, for one device. The same device may ask again: its
/// first answer could have been lost on the way.
async fn take(
    c: &Shared,
    code: &str,
    device: &str,
) -> Result<Result<String, InviteState>, StatusCode> {
    let Some(code) = Code::read(code) else {
        return Ok(Err(InviteState::Unknown));
    };
    let account: Option<i64> = sqlx::query_scalar(
        "UPDATE bez_invites SET used_at=coalesce(used_at,now()), device_hash=coalesce(device_hash,$2)
          WHERE code_hash=$1 AND expires_at>now() AND (used_at IS NULL OR device_hash=$2) RETURNING account_id",
    )
    .bind(code.digest())
    .bind(invitation::digest(device))
    .fetch_optional(&c.store.db)
    .await
    .map_err(|_| UNAVAILABLE)?;
    let Some(account) = account else {
        return Ok(Err(state(c, Some(&code)).await?));
    };
    Ok(owner(c, account)
        .await?
        .map(|(_, token)| token)
        .ok_or(InviteState::Unknown))
}

async fn installers(c: &Shared) -> Vec<&'static str> {
    let mut ready = Vec::new();
    if invitation::read_by(&c.packages.version) {
        for platform in PLATFORMS {
            if published(&c.packages, platform).await {
                ready.push(platform);
            }
        }
    }
    ready
}
async fn page(State(c): State<Shared>, Path(code): Path<String>) -> Reply {
    let state = state(&c, Code::read(&code).as_ref()).await?;
    let (status, ready) = match state {
        InviteState::Unknown => (StatusCode::NOT_FOUND, Vec::new()),
        InviteState::Fresh => (StatusCode::OK, installers(&c).await),
        _ => (StatusCode::OK, Vec::new()),
    };
    Ok(private((
        status,
        axum::response::Html(invitation::page(state, &ready)),
    )))
}
async fn qr(State(c): State<Shared>, Path(code): Path<String>) -> Reply {
    let Some(code) = Code::read(&code) else {
        return Ok(refused(InviteState::Unknown));
    };
    let svg = qrcode::QrCode::new(format!("{}/join/{}", site(&c), code.written()))
        .map_err(|_| UNAVAILABLE)?
        .render::<qrcode::render::svg::Color>()
        .min_dimensions(180, 180)
        .build();
    Ok(private(([(header::CONTENT_TYPE, "image/svg+xml")], svg)))
}
async fn linux(State(c): State<Shared>, Path(code): Path<String>) -> Reply {
    let code = Code::read(&code);
    let text = match (state(&c, code.as_ref()).await?, code) {
        (InviteState::Fresh, Some(code)) => {
            let link = format!("{}/join/{}", site(&c), code.written());
            invitation::linux_script(Some(&link), &format!("{link}/download"))
        }
        (state, _) => invitation::linux_refusal(state),
    };
    Ok(private(text))
}
/// The same file for everybody; the installer reads the code from its own name.
async fn download(
    State(c): State<Shared>,
    Path((code, platform)): Path<(String, String)>,
) -> Reply {
    let code = Code::read(&code);
    let state = state(&c, code.as_ref()).await?;
    let (InviteState::Fresh, Some(code)) = (state, code) else {
        return Ok(refused(state));
    };
    let ending = filename(&c.packages.version, &platform)
        .filter(|_| invitation::read_by(&c.packages.version))
        .and_then(|name| {
            [".tar.gz", ".exe", ".pkg"]
                .into_iter()
                .find(|ending| name.ends_with(ending))
        });
    let file = match ending {
        Some(ending) => {
            serve(
                &c.packages,
                &platform,
                &format!("BezVPN-{}{ending}", code.written()),
            )
            .await
        }
        None => None,
    };
    Ok(file.unwrap_or_else(|| {
        failed(
            StatusCode::NOT_FOUND,
            "Установщик для этой системы ещё не опубликован.",
        )
    }))
}
async fn phone(
    State(c): State<Shared>,
    Path(code): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Reply {
    if !from_us(&c, &headers) {
        return Ok(failed(
            StatusCode::FORBIDDEN,
            "Откройте ссылку в браузере телефона.",
        ));
    }
    let Some(device) = device(&body) else {
        return Ok(failed(
            StatusCode::BAD_REQUEST,
            "Обновите страницу и попробуйте ещё раз.",
        ));
    };
    Ok(match take(&c, &code, &format!("phone:{device}")).await? {
        Err(state) => refused(state),
        Ok(token) => {
            let link = format!(
                "{}/sub/{}/plain",
                site(&c),
                super::profiles::component(&token)
            );
            let (v2box, happ) = phone_links(&link);
            private(Json(json!({"link":link,"v2box":v2box,"happ":happ})))
        }
    })
}
/// A client signs in: what it gets is the same as with a login and password.
async fn enter(State(c): State<Shared>, Path(code): Path<String>, body: Bytes) -> Reply {
    let Some(device) = device(&body) else {
        return Ok(failed(StatusCode::BAD_REQUEST, "Bad device"));
    };
    Ok(match take(&c, &code, &device).await? {
        Err(state) => refused(state),
        Ok(token) => private(Json(super::provision(&c, &token))).into_response(),
    })
}

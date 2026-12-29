use super::{sid, Store, UNAVAILABLE};
use axum::{
    extract::{FromRequest, Path, Request, State},
    http::{header, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    routing::{get, patch, post},
    Extension, Form, Json, Router,
};
use bez_panel_server::{account_pg_port as sql, account_update::*, operator, session_admission::*};
use rand::{rngs::OsRng, RngCore};
use serde_json::{json, Value};
use sqlx::{Postgres, Transaction};

type Tx = Transaction<'static, Postgres>;
type Reply = Result<Response, StatusCode>;
const BAD: StatusCode = StatusCode::BAD_REQUEST;

pub(super) fn routes() -> Router<Store> {
    Router::new()
        .route("/api/admin/users", get(list).post(create))
        .route("/api/admin/users/:id", patch(edit).delete(remove))
        .route("/api/admin/users/:id/update", post(edit))
        .route("/api/admin/users/:id/rotate-token", post(rotate))
        .route("/api/admin/users/:id/routing/toggle", post(settings))
        .route("/api/admin/users/:id/smart-dns/generate", post(settings))
        .route("/api/admin/users/:id/smart-dns/toggle", post(settings))
        .route("/api/admin/users/:id/endpoint-scope", post(settings))
        .route("/api/admin/clients/grant-all", post(grant))
        .route("/api/admin/clients/grant-working", post(grant))
}

pub(super) async fn admin(State(store): State<Store>, mut req: Request, next: Next) -> Reply {
    let principal = read_session(&store, sid(req.headers())).await?;
    let accept = req
        .headers()
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok());
    match require_role(principal.as_ref().map(|p| p.role), Role::Admin, accept) {
        Admission::Allow => {
            req.extensions_mut()
                .insert(principal.ok_or(StatusCode::UNAUTHORIZED)?);
            Ok(next.run(req).await)
        }
        Admission::Reject {
            location: Some(url),
            ..
        } => Ok(redirect(url)),
        _ => Ok((
            StatusCode::UNAUTHORIZED,
            Json(json!({"error":"unauthorized"})),
        )
            .into_response()),
    }
}
fn redirect(url: &str) -> Response {
    (StatusCode::FOUND, [(header::LOCATION, url)]).into_response()
}
fn ok() -> Response {
    Json(json!({"ok":true})).into_response()
}
fn db_error(_: sqlx::Error) -> StatusCode {
    UNAVAILABLE
}

pub(super) async fn fields(req: Request) -> Result<Value, StatusCode> {
    if req
        .headers()
        .get(header::CONTENT_TYPE)
        .is_some_and(|v| v.as_bytes().starts_with(b"application/json"))
    {
        return Json::<Value>::from_request(req, &())
            .await
            .map(|v| v.0)
            .map_err(|_| BAD);
    }
    let Form(pairs) = Form::<Vec<(String, String)>>::from_request(req, &())
        .await
        .map_err(|_| BAD)?;
    pairs.into_iter().try_fold(json!({}), |mut obj, (k, v)| {
        if k == "endpointIds" {
            if obj[k.as_str()].is_null() {
                obj[k.as_str()] = json!([])
            }
            obj[k.as_str()]
                .as_array_mut()
                .ok_or(BAD)?
                .push(Value::String(v));
        } else if obj.get(&k).is_some() {
            return Err(BAD);
        } else {
            obj[k] = Value::String(v)
        }
        Ok(obj)
    })
}
fn text(v: &Value, k: &str) -> Result<Option<String>, StatusCode> {
    v.get(k)
        .map(|s| s.as_str().map(str::to_owned).ok_or(BAD))
        .transpose()
}
fn command(
    actor: &SessionPrincipal,
    mode: UpdateMode,
    v: &Value,
) -> Result<UpdateCommand, StatusCode> {
    if !v.is_object() {
        return Err(BAD);
    }
    let endpoint_ids = match v.get("endpointIds") {
        None => None,
        Some(Value::String(s)) => Some(EndpointIds::One(s.clone())),
        Some(a @ Value::Array(_)) => Some(EndpointIds::Many(
            serde_json::from_value(a.clone()).map_err(|_| BAD)?,
        )),
        _ => return Err(BAD),
    };
    let enabled = match v.get("enabled") {
        None => None,
        Some(Value::Bool(b)) => Some(EnabledInput::Bool(*b)),
        Some(Value::String(s)) => Some(EnabledInput::Text(s.clone())),
        _ => return Err(BAD),
    };
    plan_update(
        Some(actor),
        mode,
        UpdateInput {
            login: text(v, "login")?,
            display_name: text(v, "displayName")?,
            password: text(v, "password")?,
            enabled,
            endpoint_ids,
        },
    )
    .map_err(|_| BAD)
}
fn random_hex<const N: usize>() -> Result<String, StatusCode> {
    let mut bytes = [0; N];
    OsRng.try_fill_bytes(&mut bytes).map_err(|_| UNAVAILABLE)?;
    Ok(hex::encode(bytes))
}
pub(super) async fn password_hash(store: &Store, password: String) -> Result<String, StatusCode> {
    let salt = random_hex::<16>()?;
    let permit = store
        .workers
        .clone()
        .try_acquire_owned()
        .map_err(|_| UNAVAILABLE)?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let mut output = [0u8; 64];
        let params = scrypt::Params::new(14, 8, 1, 64).map_err(|_| UNAVAILABLE)?;
        scrypt::scrypt(password.as_bytes(), salt.as_bytes(), &params, &mut output)
            .map_err(|_| UNAVAILABLE)?;
        Ok(format!("scrypt${salt}${}", hex::encode(output)))
    })
    .await
    .map_err(|_| UNAVAILABLE)?
}
pub(super) async fn users(store: &Store) -> Result<String, StatusCode> {
    let body:String=sqlx::query_scalar("SELECT json_build_object('users',coalesce(json_agg(u),'[]'))::text FROM (
        SELECT a.id::text account_id,a.login,a.display_name,a.enabled,a.routing_enabled,a.endpoint_scope,
        v.id::text client_id,v.xray_uuid::text,v.enabled client_enabled,
        (SELECT token FROM subscription_tokens WHERE client_id=v.id AND enabled ORDER BY created_at DESC LIMIT 1) token,
        ARRAY(SELECT cp.endpoint_id FROM client_profiles cp JOIN endpoints e ON e.id=cp.endpoint_id WHERE cp.client_id=v.id ORDER BY e.sort_order) profiles,
        (SELECT count(*) FROM happ_hwids WHERE account_id=a.id) device_count,
        (SELECT status FROM happ_installs WHERE account_id=a.id) happ_status,
        d.client_id smart_dns_client_id,d.enabled smart_dns_enabled
        FROM accounts a JOIN vpn_clients v ON v.account_id=a.id LEFT JOIN smart_dns_clients d ON d.account_id=a.id
        WHERE a.role='user' ORDER BY a.created_at DESC) u").fetch_one(&store.db).await.map_err(db_error)?;
    Ok(body)
}
async fn list(State(store): State<Store>) -> Reply {
    let body = users(&store).await?;
    Ok((
        [(header::CONTENT_TYPE, "application/json; charset=utf-8")],
        body,
    )
        .into_response())
}
async fn profiles(tx: &mut Tx, client: i64, ids: &[String]) -> Result<(), StatusCode> {
    sqlx::query(sql::DELETE_UNSELECTED_PRIVATE)
        .bind(client)
        .bind(ids)
        .execute(&mut **tx)
        .await
        .map_err(db_error)?;
    for id in ids {
        sqlx::query(sql::INSERT_SELECTED)
            .bind(client)
            .bind(id)
            .execute(&mut **tx)
            .await
            .map_err(db_error)?;
    }
    sqlx::query(sql::BACKFILL_ENABLED)
        .bind(client)
        .execute(&mut **tx)
        .await
        .map_err(db_error)?;
    Ok(())
}
async fn issue(store: &Store, tx: &mut Tx, client: i64) -> Result<String, StatusCode> {
    let token = store.new_session_token(32)?;
    sqlx::query("INSERT INTO subscription_tokens(client_id,token) VALUES($1,$2)")
        .bind(client)
        .bind(&token)
        .execute(&mut **tx)
        .await
        .map_err(db_error)?;
    Ok(token)
}
async fn create(
    State(store): State<Store>,
    Extension(actor): Extension<SessionPrincipal>,
    req: Request,
) -> Reply {
    let body = fields(req).await?;
    let cmd = command(&actor, UpdateMode::JsonPatch, &body)?;
    let uuid = text(&body, "xrayUuid")?.filter(|s| !s.is_empty());
    let hash = password_hash(&store, cmd.password.ok_or(BAD)?).await?;
    let mut tx = store.db.begin().await.map_err(db_error)?;
    let id:i64=sqlx::query_scalar("INSERT INTO accounts(login,display_name,password_hash,role) VALUES($1,$2,$3,'user') RETURNING id")
        .bind(cmd.login.ok_or(BAD)?).bind(cmd.display_name.ok_or(BAD)?).bind(hash).fetch_one(&mut *tx).await.map_err(db_error)?;
    let client=sqlx::query_scalar("INSERT INTO vpn_clients(account_id,xray_uuid) VALUES($1,coalesce($2::text::uuid,gen_random_uuid())) RETURNING id")
        .bind(id).bind(uuid).fetch_one(&mut *tx).await.map_err(db_error)?;
    issue(&store, &mut tx, client).await?;
    profiles(&mut tx, client, &cmd.endpoint_ids).await?;
    tx.commit().await.map_err(db_error)?;
    Ok(redirect("/admin"))
}
async fn target(store: &Store, id: i64) -> Result<(Tx, i64), StatusCode> {
    let mut tx = store.db.begin().await.map_err(db_error)?;
    let client=sqlx::query_scalar("SELECT v.id FROM accounts a JOIN vpn_clients v ON v.account_id=a.id WHERE a.role='user' AND a.id=$1 FOR UPDATE OF a,v")
        .bind(id).fetch_optional(&mut *tx).await.map_err(db_error)?.ok_or(StatusCode::NOT_FOUND)?;
    Ok((tx, client))
}
async fn edit(
    State(store): State<Store>,
    Path(id): Path<i64>,
    Extension(actor): Extension<SessionPrincipal>,
    req: Request,
) -> Reply {
    let form = req.method() == axum::http::Method::POST;
    let cmd = command(
        &actor,
        if form {
            UpdateMode::HtmlForm
        } else {
            UpdateMode::JsonPatch
        },
        &fields(req).await?,
    )?;
    let hash = match cmd.password {
        Some(p) => Some(password_hash(&store, p).await?),
        None => None,
    };
    let (mut tx, client) = target(&store, id).await?;
    if cmd.login.is_some() || cmd.display_name.is_some() || hash.is_some() || cmd.enabled.is_some()
    {
        sqlx::query(sql::UPDATE_ACCOUNT)
            .bind(id)
            .bind(cmd.login)
            .bind(cmd.display_name)
            .bind(hash)
            .bind(cmd.enabled)
            .execute(&mut *tx)
            .await
            .map_err(db_error)?;
    }
    if let Some(enabled) = cmd.enabled {
        sqlx::query(sql::UPDATE_CLIENT)
            .bind(id)
            .bind(enabled)
            .execute(&mut *tx)
            .await
            .map_err(db_error)?;
    }
    profiles(&mut tx, client, &cmd.endpoint_ids).await?;
    tx.commit().await.map_err(db_error)?;
    Ok(if form {
        redirect(&format!("/admin/users/{id}"))
    } else {
        ok()
    })
}
async fn remove(State(store): State<Store>, Path(id): Path<i64>) -> Reply {
    sqlx::query("DELETE FROM accounts WHERE id=$1 AND role='user'")
        .bind(id)
        .execute(&store.db)
        .await
        .map_err(db_error)?;
    Ok(ok())
}
async fn rotate(State(store): State<Store>, Path(id): Path<i64>) -> Reply {
    let (mut tx, client) = target(&store, id).await?;
    sqlx::query("UPDATE subscription_tokens SET enabled=false WHERE client_id=$1")
        .bind(client)
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
    let token = issue(&store, &mut tx, client).await?;
    tx.commit().await.map_err(db_error)?;
    Ok(Json(json!({"token":token})).into_response())
}
async fn settings(
    State(store): State<Store>,
    Extension(actor): Extension<SessionPrincipal>,
    Path(id): Path<i64>,
    req: Request,
) -> Reply {
    let path = req.uri().path().to_owned();
    let scope = path.ends_with("/endpoint-scope");
    let data = if path.ends_with("/generate") {
        Value::Null
    } else {
        fields(req).await?
    };
    let (mut tx, client) = target(&store, id).await?;
    if scope {
        let value = match data["scope"].as_str() {
            Some(s @ ("all" | "working")) => s,
            _ => return Err(BAD),
        };
        scope_actor(&mut tx, &actor).await?;
        sqlx::query("UPDATE accounts SET endpoint_scope=$2,updated_at=now() WHERE id=$1")
            .bind(id)
            .bind(value)
            .execute(&mut *tx)
            .await
            .map_err(db_error)?;
        sqlx::query(sql::BACKFILL_ENABLED)
            .bind(client)
            .execute(&mut *tx)
            .await
            .map_err(db_error)?;
    } else if path.ends_with("/generate") {
        sqlx::query("INSERT INTO smart_dns_clients(account_id,client_id,enabled,updated_at) VALUES($1,$2,true,now()) ON CONFLICT(account_id) DO UPDATE SET client_id=excluded.client_id,enabled=true,updated_at=now()")
            .bind(id).bind(random_hex::<24>()?).execute(&mut *tx).await.map_err(db_error)?;
    } else {
        let enabled = match data["enabled"].as_str() {
            Some("true") => true,
            Some("false") => false,
            _ => return Err(BAD),
        };
        let query = if path.ends_with("/routing/toggle") {
            "UPDATE accounts SET routing_enabled=$2,updated_at=now() WHERE id=$1"
        } else {
            "UPDATE smart_dns_clients SET enabled=$2,updated_at=now() WHERE account_id=$1"
        };
        if sqlx::query(query)
            .bind(id)
            .bind(enabled)
            .execute(&mut *tx)
            .await
            .map_err(db_error)?
            .rows_affected()
            == 0
        {
            return Ok((
                StatusCode::NOT_FOUND,
                Json(json!({"error":"smart dns client not found"})),
            )
                .into_response());
        }
    }
    tx.commit().await.map_err(db_error)?;
    Ok(if scope {
        ok()
    } else {
        redirect(&format!("/admin/users/{id}"))
    })
}
async fn grant(
    State(store): State<Store>,
    Extension(actor): Extension<SessionPrincipal>,
    req: Request,
) -> Reply {
    let all = req.uri().path().ends_with("/grant-all");
    let scope = if all { "all" } else { "working" };
    let mut tx = store.db.begin().await.map_err(db_error)?;
    scope_actor(&mut tx, &actor).await?;
    sqlx::query("UPDATE accounts SET endpoint_scope=$1,updated_at=now() WHERE role='user'")
        .bind(scope)
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
    sqlx::query("DELETE FROM client_profiles")
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
    let granted=sqlx::query("INSERT INTO client_profiles(client_id,endpoint_id)
        SELECT v.id,e.id FROM vpn_clients v JOIN accounts a ON a.id=v.account_id CROSS JOIN endpoints e LEFT JOIN endpoint_health h ON h.endpoint_id=e.id
        WHERE a.role='user' AND ($1 OR a.login=ANY($2) OR
        (a.enabled AND v.enabled AND e.enabled AND (e.config->>'public_catalog')::boolean) OR (h.pass_count>0 AND h.pass_count>=h.fail_count)) ON CONFLICT DO NOTHING")
        .bind(all).bind(operator::full_access_logins()).execute(&mut *tx).await.map_err(db_error)?.rows_affected();
    let (users,endpoints):(i64,i64)=sqlx::query_as("SELECT (SELECT count(*) FROM vpn_clients v JOIN accounts a ON a.id=v.account_id WHERE a.role='user'),
        CASE WHEN $1 THEN (SELECT count(*) FROM endpoints) ELSE (SELECT count(*) FROM endpoint_health WHERE pass_count>0 AND pass_count>=fail_count) END")
        .bind(all).fetch_one(&mut *tx).await.map_err(db_error)?;
    tx.commit().await.map_err(db_error)?;
    eprintln!(
        "bulk grant: actor={} scope={scope} granted={granted} users={users} endpoints={endpoints}",
        actor.account_id
    );
    Ok(
        Json(json!({"ok":true,"granted":granted,"users":users,"endpoints":endpoints}))
            .into_response(),
    )
}

/// Names the admin in this transaction's endpoint_scope_events row (see the
/// trigger in src/endpoint-scope-audit.ts).
async fn scope_actor(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    actor: &SessionPrincipal,
) -> Result<(), StatusCode> {
    sqlx::query("SELECT set_config('bez.scope_actor',$1,true)")
        .bind(format!(
            "admin-id:{} via bez-panel-server",
            actor.account_id
        ))
        .execute(&mut **tx)
        .await
        .map_err(db_error)?;
    Ok(())
}

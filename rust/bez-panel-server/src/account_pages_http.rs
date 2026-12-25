//! Portable native user read routes. Only explicit composition can mount them.
//! Runtime still owns the authoritative approved account projection.
use axum::{
    body::Body,
    extract::{Path,State},
    http::{header, HeaderMap, StatusCode},
    response::{Html, IntoResponse, Response},
    routing::get,
    Router,
};
use std::future::Future;

use crate::{
    admin_users_http::session_cookie,
    presentation::{authorized_account_html, login_page, AuthorizedAccountView, LoginKind},
    session_admission::{read_session, require_role, Admission, Role, SessionPrincipal},
    session_sqlx::SqlxSessionStore,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AccountPageUnavailable;

/// The snapshot owns data from an already admitted account-only projection.
pub trait AccountPageSnapshot: Send + 'static {
    fn with_view<T>(
        &self,
        consume: impl FnOnce(AuthorizedAccountView<'_>) -> T,
    ) -> Result<T, AccountPageUnavailable>;
}

pub trait AccountPageSource: Clone + Send + Sync + 'static {
    type Snapshot: AccountPageSnapshot;

    /// Called only with the account ID from the trusted eligible user session.
    /// None means there is no VPN client bundle; failures must not look absent.
    fn load_account(
        &self,
        account_id: &str,
    ) -> impl Future<Output = Result<Option<Self::Snapshot>, AccountPageUnavailable>> + Send;
}

/// Credential-bearing response, deliberately neither Debug nor Display.
pub struct UserAccountLinks(String);

impl UserAccountLinks {
    pub(crate) fn from_projected_slots(
        subscription: &str,
        slots: &[crate::account_link_slots::AccountLinkSlot<'_>],
    ) -> Self {
        use serde_json::json;
        use std::fmt::Write as _;
        // Preserve the Fastify response's field sequence as well as shapes.
        // Dynamic content is always encoded by the ordinary JSON serializer.
        let mut wire = format!(r#"{{"subscription":{},"links":["#, json!(subscription));
        for (index, slot) in slots.iter().enumerate() {
            if index != 0 {
                wire.push(',');
            }
            write!(
                wire,
                r#"{{"id":{},"label":{},"available":{},"url":{},"reason":{}}}"#,
                json!(slot.id()),
                json!(slot.label()),
                slot.url().is_some(),
                json!(slot.url()),
                json!(slot.reason()),
            )
            .expect("write to string");
        }
        wire.push_str("]}");
        Self(wire)
    }
}

pub trait AccountLinksSource: Clone + Send + Sync + 'static {
    /// The caller has already admitted a user and selected their account ID.
    fn load_links(
        &self,
        account_id: &str,
    ) -> impl Future<Output = Result<Option<UserAccountLinks>, AccountPageUnavailable>> + Send;
}

#[derive(Clone)]
struct AccountState<S> {
    sessions: SqlxSessionStore,
    source: S,
}

pub fn mount_account_pages<S: AccountPageSource>(
    base: Router,
    sessions: SqlxSessionStore,
    source: S,
) -> Router {
    base.merge(
        Router::new()
            .route("/login", get(login::<S>))
            .route("/account", get(account::<S>))
            .with_state(AccountState { sessions, source }),
    )
}

pub fn mount_account_links<S: AccountLinksSource>(
    base: Router,
    sessions: SqlxSessionStore,
    source: S,
) -> Router {
    base.merge(
        Router::new()
            .route("/api/user/links", get(account_links::<S>))
            .with_state(AccountState { sessions, source }),
    )
}

/// The admin route uses the same already-qualified account reader and admits
/// the caller before accepting a target account. It is never mounted publicly.
pub fn mount_admin_account_links<S: AccountLinksSource>(
    base:Router,sessions:SqlxSessionStore,source:S,
)->Router{
    base.merge(Router::new().route("/api/admin/users/:id/links",get(admin_account_links::<S>))
        .with_state(AccountState{sessions,source}))
}

async fn principal(
    sessions: &SqlxSessionStore,
    headers: &HeaderMap,
) -> Result<Option<SessionPrincipal>, AccountPageUnavailable> {
    let cookie = session_cookie(headers);
    read_session(sessions, cookie.as_deref())
        .await
        .map_err(|_| AccountPageUnavailable)
}

fn unavailable() -> Response {
    Response::builder()
        .status(StatusCode::INTERNAL_SERVER_ERROR)
        .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
        .body(Body::from(r#"{"statusCode":500,"error":"Internal Server Error","message":"Internal Server Error"}"#))
        .expect("static unavailable metadata")
}

fn redirect(destination: &'static str) -> Response {
    Response::builder()
        .status(StatusCode::FOUND)
        .header(header::LOCATION, destination)
        .body(Body::empty())
        .expect("static redirect metadata")
}

fn role_rejection(role: Option<Role>, required:Role, headers: &HeaderMap) -> Option<Response> {
    let accept = headers
        .get_all(header::ACCEPT)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .collect::<Vec<_>>()
        .join(", ");
    match require_role(role, required, Some(&accept)) {
        Admission::Allow => None,
        Admission::Reject {
            status,
            location,
            content_type,
            body,
        } => {
            let mut response = Response::builder().status(status);
            if let Some(location) = location {
                response = response.header(header::LOCATION, location);
            }
            if let Some(content_type) = content_type {
                response = response.header(header::CONTENT_TYPE, content_type);
            }
            Some(
                response
                    .body(Body::from(body))
                    .expect("static role denial metadata"),
            )
        }
    }
}

async fn login<S: AccountPageSource>(
    State(state): State<AccountState<S>>,
    headers: HeaderMap,
) -> Response {
    match principal(&state.sessions, &headers).await {
        Ok(Some(user)) if user.role == Role::User => redirect("/account"),
        Ok(_) => Html(login_page(LoginKind::User, None)).into_response(),
        Err(_) => unavailable(),
    }
}

async fn account<S: AccountPageSource>(
    State(state): State<AccountState<S>>,
    headers: HeaderMap,
) -> Response {
    let viewer = match admitted_user(&state.sessions, &headers).await {
        Ok(viewer) => viewer,
        Err(response) => return response,
    };
    match state.source.load_account(&viewer.account_id).await {
        Ok(Some(snapshot)) => match snapshot.with_view(authorized_account_html) {
            Ok(html) => Html(html).into_response(),
            Err(_) => unavailable(),
        },
        Ok(None) => (StatusCode::NOT_FOUND, "vpn client not found").into_response(),
        Err(_) => unavailable(),
    }
}

async fn admitted_user(
    sessions: &SqlxSessionStore,
    headers: &HeaderMap,
) -> Result<SessionPrincipal, Response> {
    let viewer = principal(sessions, headers)
        .await
        .map_err(|_| unavailable())?;
    if let Some(denied) = role_rejection(viewer.as_ref().map(|viewer| viewer.role),Role::User, headers) {
        return Err(denied);
    }
    viewer.ok_or_else(unavailable)
}

async fn account_links<S: AccountLinksSource>(
    State(state): State<AccountState<S>>,
    headers: HeaderMap,
) -> Response {
    let viewer = match admitted_user(&state.sessions, &headers).await {
        Ok(viewer) => viewer,
        Err(response) => return response,
    };
    link_response(&state.source,&viewer.account_id).await
}

fn target_account_id(raw:&str)->Option<String>{
    // PostgreSQL bigint input accepts signed decimal, leading zeros and ASCII
    // whitespace. Canonicalize it before handing off to the existing reader.
    raw.trim_matches(|c:char|c.is_ascii_whitespace()).parse::<i64>().ok().map(|value|value.to_string())
}

async fn admin_account_links<S:AccountLinksSource>(
    State(state):State<AccountState<S>>,headers:HeaderMap,Path(id):Path<String>,
)->Response{
    let viewer=match principal(&state.sessions,&headers).await{
        Ok(viewer)=>viewer,Err(_)=>return unavailable(),
    };
    if let Some(denied)=role_rejection(viewer.as_ref().map(|viewer|viewer.role),Role::Admin,&headers){return denied}
    let Some(target)=target_account_id(&id)else{return unavailable()};
    link_response(&state.source,&target).await
}

async fn link_response<S:AccountLinksSource>(source:&S,account_id:&str)->Response{
    let (status, body) = match source.load_links(account_id).await {
        Ok(Some(links)) => (StatusCode::OK, Body::from(links.0)),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Body::from(r#"{"error":"not found"}"#),
        ),
        Err(_) => return unavailable(),
    };
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
        .body(body)
        .expect("static account link response metadata")
}


#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn target_is_decimal_bigint(){
        for (raw,expected) in [("42",Some("42")),("0001",Some("1")),(" +2 ",Some("2")),
            ("-0",Some("0")),("9223372036854775808",None),("1.0",None),("1;select 1",None)]{
            assert_eq!(target_account_id(raw),expected.map(str::to_owned));
        }
    }
}

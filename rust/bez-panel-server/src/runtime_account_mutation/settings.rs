//! Existing per-account scope and routing toggles, using the same explicit
//! account writer with extra, separately admitted column capabilities.
use super::{json_response,WriteState};
use crate::{admin_users_http::{admit_admin_principal,AdminUsersService},
    admin_write_request::{form_encoding,parse_form,same_origin}};
use axum::{body::{Body,to_bytes},extract::{Path,Request,State},http::{header,StatusCode},
    response::Response,routing::post,Router};
use serde_json::Value;
use sqlx::PgPool;

#[derive(Clone,Copy,Debug,Eq,PartialEq)]
enum Scope{All,Working}
impl Scope{
    fn wire(self)->&'static str{match self{Self::All=>"all",Self::Working=>"working"}}
}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
enum Mode{Scope,Routing}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
enum Setting{Scope(Scope),Routing(bool)}
fn parse(mode:Mode,body:&Value)->Option<Setting>{
    match (mode,body["scope"].as_str(),body["enabled"].as_str()){
        (Mode::Scope,Some("all"),_)=>Some(Setting::Scope(Scope::All)),
        (Mode::Scope,Some("working"),_)=>Some(Setting::Scope(Scope::Working)),
        (Mode::Routing,_,Some("true"))=>Some(Setting::Routing(true)),
        (Mode::Routing,_,Some("false"))=>Some(Setting::Routing(false)),
        _=>None,
    }
}
pub(super) async fn admit_writer(pool:&PgPool)->bool{
    sqlx::query_scalar::<_,bool>("select has_column_privilege('accounts','endpoint_scope','UPDATE') and has_column_privilege('accounts','routing_enabled','UPDATE')")
        .fetch_one(pool).await.unwrap_or(false)
}
pub(super) fn routes<A:AdminUsersService>(router:Router<WriteState<A>>)->Router<WriteState<A>>{
    router.route("/api/admin/users/:id/endpoint-scope",post(scope::<A>))
        .route("/api/admin/users/:id/routing/toggle",post(routing::<A>))
}
async fn scope<A:AdminUsersService>(State(state):State<WriteState<A>>,Path(id):Path<String>,request:Request)->Response{
    change(state,id,request,Mode::Scope).await
}
async fn routing<A:AdminUsersService>(State(state):State<WriteState<A>>,Path(id):Path<String>,request:Request)->Response{
    change(state,id,request,Mode::Routing).await
}
async fn change<A:AdminUsersService>(state:WriteState<A>,id:String,request:Request,mode:Mode)->Response{
    if let Err(denial)=admit_admin_principal(&state.admin,request.headers()).await{return denial}
    if !same_origin(request.headers(),&state.origin){return json_response(StatusCode::FORBIDDEN,"invalid request origin")}
    let Some(encoding)=form_encoding(request.headers())else{return json_response(StatusCode::UNSUPPORTED_MEDIA_TYPE,"Unsupported Media Type")};
    let bytes=match to_bytes(request.into_body(),1024*1024).await{
        Ok(bytes)=>bytes,Err(_)=>return json_response(StatusCode::PAYLOAD_TOO_LARGE,"Request body is unavailable"),
    };
    let Some(setting)=parse_form(&bytes,encoding).and_then(|value|parse(mode,&value))else{return json_response(StatusCode::BAD_REQUEST,"invalid account setting")};
    let Ok(target)=id.trim_matches(|c:char|c.is_ascii_whitespace()).parse::<i64>()else{return json_response(StatusCode::BAD_REQUEST,"invalid account id")};
    let Ok(_permit)=state.workers.try_acquire_owned()else{return json_response(StatusCode::SERVICE_UNAVAILABLE,"account update busy")};
    match apply(&state.pool,target,setting).await{
        Ok(true) if mode==Mode::Routing=>Response::builder().status(StatusCode::FOUND)
            .header(header::LOCATION,format!("/admin/users/{target}")).header(header::CACHE_CONTROL,"no-store")
            .body(Body::empty()).expect("static redirect"),
        Ok(true)=>Response::builder().status(StatusCode::OK).header(header::CACHE_CONTROL,"no-store")
            .header(header::CONTENT_TYPE,"application/json; charset=utf-8").body(Body::from(r#"{"ok":true}"#)).expect("static response"),
        Ok(false)=>json_response(StatusCode::NOT_FOUND,if mode==Mode::Scope{"user not found"}else{"not found"}),
        Err(_)=>json_response(StatusCode::INTERNAL_SERVER_ERROR,"account setting unavailable"),
    }
}

/// The Node getUser route requires a user and client, including disabled ones.
/// Lock both rows in this transaction instead of reading the complete account
/// including unrelated tokens, credentials, Happ or SmartDNS records.
async fn apply(pool:&PgPool,id:i64,setting:Setting)->Result<bool,()>{
    let mut tx=pool.begin().await.map_err(|_|())?;
    let result=apply_locked(&mut tx,id,setting).await;
    match result{
        Ok(true)=>{tx.commit().await.map_err(|_|())?;Ok(true)},
        Ok(false)=>{tx.rollback().await.map_err(|_|())?;Ok(false)},
        Err(_)=>{tx.rollback().await.map_err(|_|())?;Err(())},
    }
}
async fn apply_locked(tx:&mut sqlx::Transaction<'_,sqlx::Postgres>,id:i64,setting:Setting)->Result<bool,()>{
    let users=sqlx::query_scalar::<_,i64>("select a.id from accounts a join vpn_clients vc on vc.account_id=a.id
        where a.id=$1 and a.role='user' for update of a,vc")
        .bind(id).fetch_all(&mut **tx).await.map_err(|_|())?;
    if users.is_empty(){return Ok(false)}
    if users.as_slice()!=[id]{return Err(())}
    let updated=match setting{
        Setting::Routing(enabled)=>sqlx::query("update accounts set routing_enabled=$2,updated_at=now() where id=$1 and role='user'")
            .bind(id).bind(enabled).execute(&mut **tx).await.map_err(|_|())?,
        Setting::Scope(scope)=>sqlx::query("update accounts set endpoint_scope=$2,updated_at=now() where id=$1 and role='user'")
            .bind(id).bind(scope.wire()).execute(&mut **tx).await.map_err(|_|())?,
    };
    if updated.rows_affected()!=1{return Err(())}
    if matches!(setting,Setting::Scope(_)){
        sqlx::query("insert into client_profiles(client_id,endpoint_id)
            select vc.id,e.id from vpn_clients vc cross join endpoints e
            where vc.account_id=$1 and e.enabled=true
            on conflict(client_id,endpoint_id) do nothing")
            .bind(id).execute(&mut **tx).await.map_err(|_|())?;
    }
    Ok(true)
}
#[cfg(test)]
mod tests{
    use super::*;
    use serde_json::json;
    #[test]fn legacy_choice_wire_is_exact(){
        assert_eq!(parse(Mode::Scope,&json!({"scope":"all"})),Some(Setting::Scope(Scope::All)));
        assert_eq!(parse(Mode::Scope,&json!({"scope":"working"})),Some(Setting::Scope(Scope::Working)));
        assert_eq!(parse(Mode::Routing,&json!({"enabled":"false"})),Some(Setting::Routing(false)));
        assert_eq!(parse(Mode::Routing,&json!({"enabled":true})),None);
        assert_eq!(parse(Mode::Scope,&json!({"scope":"unknown"})),None);
    }
}

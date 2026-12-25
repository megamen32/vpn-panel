//! Native HTTP boundary for the existing transactional account-update port.
//! The store is explicitly scoped by the caller; no default writer or grant.
use crate::{
    account_mutation::{apply_account_update,MutationResult},
    account_pg_port::{PasswordHashPort,PgAccountStore},
    account_sqlx::SqlxAccountDriver,
    account_update::{EnabledInput,EndpointIds,UpdateMode,UpdateInput},
    admin_users_http::{admit_admin_principal,AdminUsersService},
    admin_write_request::{form_encoding,parse_form,public_origin,same_origin},
    legacy_node_scrypt::hash_password_with_salt,
};
use axum::{body::{Body,to_bytes},extract::{Path,Request,State},http::{header,StatusCode},
    response::Response,routing::{patch,post},Router};
use serde_json::{json,Value};
use sqlx::PgPool;
use std::{io,sync::Arc};
use tokio::sync::Semaphore;
mod settings;

const SCOPED_WRITER:&str=r#"
select exists(select 1 from pg_catalog.pg_roles where rolname=current_user
 and not rolsuper and not rolcreaterole and not rolbypassrls and not rolreplication)
and has_column_privilege('accounts','id','SELECT')
and has_column_privilege('accounts','role','SELECT')
and has_column_privilege('accounts','login','UPDATE')
and has_column_privilege('accounts','display_name','UPDATE')
and has_column_privilege('accounts','enabled','UPDATE')
and has_column_privilege('accounts','password_hash','UPDATE')
and not has_column_privilege('accounts','password_hash','SELECT')
and not has_column_privilege('accounts','role','UPDATE')
and not has_column_privilege('accounts','id','UPDATE')
and not has_any_column_privilege('accounts','INSERT')
and not has_table_privilege('accounts','DELETE,TRUNCATE')
and has_column_privilege('vpn_clients','account_id','SELECT')
and has_column_privilege('vpn_clients','enabled','UPDATE')
and not has_column_privilege('vpn_clients','account_id','UPDATE')
and not has_any_column_privilege('vpn_clients','INSERT')
and not has_table_privilege('vpn_clients','DELETE,TRUNCATE')
and has_column_privilege('client_profiles','client_id','INSERT')
and has_column_privilege('client_profiles','endpoint_id','INSERT')
and has_table_privilege('client_profiles','DELETE')
and not has_any_column_privilege('client_profiles','UPDATE')
and not has_table_privilege('client_profiles','TRUNCATE')
and not has_any_column_privilege('endpoints','INSERT,UPDATE')
and not has_table_privilege('endpoints','DELETE,TRUNCATE')
and not has_any_column_privilege('sessions','SELECT,INSERT,UPDATE')
and not has_table_privilege('sessions','DELETE,TRUNCATE')
and not has_any_column_privilege('subscription_tokens','SELECT,INSERT,UPDATE')
and not has_table_privilege('subscription_tokens','DELETE,TRUNCATE')
"#;

#[derive(Clone,Copy)]
struct RuntimePassword;
impl PasswordHashPort for RuntimePassword{
    type Error=();
    async fn hash(&self,password:&str)->Result<String,()>{
        // Already on the bounded blocking worker. Generate fresh salt at the
        // runtime edge; the pure hash adapter never acquires randomness.
        let mut salt=[0u8;16];
        getrandom::getrandom(&mut salt).map_err(|_|())?;
        hash_password_with_salt(password,salt).map_err(|_|())
    }
}
#[derive(Clone)]
struct WriteState<A>{admin:A,pool:PgPool,origin:String,workers:Arc<Semaphore>}
pub async fn mount_explicit<A:AdminUsersService>(base:Router,admin:A,writer:PgPool,public_base:&str,settings_enabled:bool)->io::Result<Router>{
    let valid=sqlx::query_scalar::<_,bool>(SCOPED_WRITER).fetch_one(&writer).await.unwrap_or(false);
    if !valid{return Err(io::Error::other("native account update requires a scoped writer without password read"))}
    let origin=public_origin(public_base).ok_or_else(||io::Error::other("invalid account update origin"))?;
    if settings_enabled&&!settings::admit_writer(&writer).await{
        return Err(io::Error::other("account settings require existing scoped routing/scope writer privileges"));
    }
    let router=Router::new().route("/api/admin/users/:id",patch(json_patch::<A>))
        .route("/api/admin/users/:id/update",post(html_form::<A>));
    let router=if settings_enabled{settings::routes(router)}else{router};
    Ok(base.merge(router.with_state(WriteState{admin,pool:writer,origin,workers:Arc::new(Semaphore::new(2))})))
}

fn input(value:Value)->Option<UpdateInput>{
    let fields=value.as_object()?;
    let text=|key|match fields.get(key){None=>Some(None),Some(Value::String(value))=>Some(Some(value.clone())),_=>None};
    let enabled=match fields.get("enabled"){
        None=>None,Some(Value::Bool(value))=>Some(EnabledInput::Bool(*value)),
        Some(Value::String(value))=>Some(EnabledInput::Text(value.clone())),_=>return None,
    };
    let endpoint_ids=match fields.get("endpointIds"){
        None=>None,Some(Value::String(value))=>Some(EndpointIds::One(value.clone())),
        Some(Value::Array(rows))=>Some(EndpointIds::Many(rows.iter().map(|value|value.as_str().map(str::to_owned)).collect::<Option<Vec<_>>>()?)),
        _=>return None,
    };
    Some(UpdateInput{login:text("login")?,display_name:text("displayName")?,password:text("password")?,enabled,endpoint_ids})
}
fn json_response(status:StatusCode,message:&str)->Response{
    Response::builder().status(status).header(header::CACHE_CONTROL,"no-store")
        .header(header::CONTENT_TYPE,"application/json; charset=utf-8")
        .body(Body::from(json!({"error":message}).to_string())).expect("static response")
}
async fn json_patch<A:AdminUsersService>(State(state):State<WriteState<A>>,Path(id):Path<String>,request:Request)->Response{
    update(state,id,request,UpdateMode::JsonPatch).await
}
async fn html_form<A:AdminUsersService>(State(state):State<WriteState<A>>,Path(id):Path<String>,request:Request)->Response{
    update(state,id,request,UpdateMode::HtmlForm).await
}
async fn update<A:AdminUsersService>(state:WriteState<A>,id:String,request:Request,mode:UpdateMode)->Response{
    let admin=match admit_admin_principal(&state.admin,request.headers()).await{
        Ok(admin)=>admin,Err(response)=>return response,
    };
    if !same_origin(request.headers(),&state.origin){return json_response(StatusCode::FORBIDDEN,"invalid request origin")}
    let Some(encoding)=form_encoding(request.headers())else{return json_response(StatusCode::UNSUPPORTED_MEDIA_TYPE,"Unsupported Media Type")};
    let bytes=match to_bytes(request.into_body(),1024*1024).await{
        Ok(bytes)=>bytes,Err(_)=>return json_response(StatusCode::PAYLOAD_TOO_LARGE,"Request body is unavailable"),
    };
    let Some(input)=parse_form(&bytes,encoding).and_then(input)else{return json_response(StatusCode::BAD_REQUEST,"invalid account update")};
    let Some(id)=id.trim_matches(|c:char|c.is_ascii_whitespace()).parse::<i64>().ok().map(|value|value.to_string())
        else{return json_response(StatusCode::BAD_REQUEST,"invalid account id")};
    let permit=match state.workers.try_acquire_owned(){
        Ok(permit)=>permit,Err(_)=>return json_response(StatusCode::SERVICE_UNAVAILABLE,"account update busy"),
    };
    // Existing transaction trait intentionally permits non-Send test doubles.
    // Drive the concrete DB operation and CPU-bound hash from the same
    // bounded blocking worker; the runtime keeps the I/O driver active.
    let handle=tokio::runtime::Handle::current();
    let target=id.clone();
    let store=PgAccountStore{driver:SqlxAccountDriver::from_primary(state.pool),password:RuntimePassword};
    let result=tokio::task::spawn_blocking(move||{
        let _permit=permit;
        handle.block_on(apply_account_update(&store,Some(&admin),&target,mode,input))
    }).await;
    match result{
        Ok(Ok(MutationResult::Updated)) if mode==UpdateMode::HtmlForm=>Response::builder().status(StatusCode::FOUND)
            .header(header::LOCATION,format!("/admin/users/{id}")).header(header::CACHE_CONTROL,"no-store").body(Body::empty()).expect("static redirect"),
        Ok(Ok(MutationResult::Updated))=>Response::builder().status(StatusCode::OK).header(header::CACHE_CONTROL,"no-store")
            .header(header::CONTENT_TYPE,"application/json; charset=utf-8").body(Body::from(r#"{"ok":true}"#)).expect("static response"),
        Ok(Ok(MutationResult::NotFound))=>json_response(StatusCode::NOT_FOUND,"user not found"),
        Ok(Err(crate::account_mutation::MutationError::Invalid(_)))=>json_response(StatusCode::BAD_REQUEST,"invalid account update"),
        _=>json_response(StatusCode::INTERNAL_SERVER_ERROR,"account update unavailable"),
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn transport_types_are_not_coerced(){
        assert!(input(json!({"login":true})).is_none());
        assert!(input(json!({"endpointIds":["first",5]})).is_none());
        let valid=input(json!({"enabled":"false","endpointIds":["a","a"],"password":""})).unwrap();
        assert!(matches!(valid.enabled,Some(EnabledInput::Text(value)) if value=="false"));
    }
}

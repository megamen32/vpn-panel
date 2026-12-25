//! Native, read-only admin run history. The caller supplies the existing,
//! independently scoped telemetry reader, not the account/session pool.
use crate::admin_users_http::{admit_admin,AdminUsersService};
use axum::{body::Body,extract::{Path,RawQuery,State},http::{header,HeaderMap,StatusCode},
    response::Response,routing::get,Router};
use serde_json::{json,Value};
use sqlx::{PgPool,Postgres,QueryBuilder};
use std::collections::BTreeMap;
use crate::vpn_test_contract::{iso_utc,js_number,NETWORK_CLASSES,CLIENTS,ACCESS_METHODS,WIRE_METHODS,HOST_ROLES,PROFILES};
mod summary;
#[cfg(target_os="linux")]
mod artifact;
#[cfg(target_os="linux")]
mod probe_projection;
#[cfg(target_os="linux")]
pub use artifact::ArtifactRoot;
#[cfg(not(target_os="linux"))]
#[derive(Clone)]
pub struct ArtifactRoot;
#[cfg(not(target_os="linux"))]
impl ArtifactRoot{
    pub fn open(_: &std::path::Path)->std::io::Result<Self>{
        Err(std::io::Error::other("telemetry artifact root requires Linux"))
    }
}


const FILTERS:[(&str,&str,&[&str]);11]=[
    ("networkClass","r.network_class = ", NETWORK_CLASSES),
    ("client","r.client = ", CLIENTS),
    ("accessMethod","r.access_method = ", ACCESS_METHODS),
    ("wireMethod","r.wire_method = ", WIRE_METHODS),
    ("hostRole","r.host_role = ", HOST_ROLES),
    ("target","r.target_id = ",&[]),("profile","r.profile = ",PROFILES),
    ("endpoint","exists(select 1 from vpn_test_events e where e.run_id=r.run_id and e.endpoint_id = ",&[]),
    ("status","r.status = ",&["running","passed","degraded","failed","error"]),
    ("from","r.started_at >= ",&[]),("to","r.started_at <= ",&[]),
];

#[derive(Debug,PartialEq)]
struct Filters{values:Vec<(&'static str,&'static str,String)>,limit:i64,offset:i64}


fn enum_issue(field:&str,choices:&[&str])->Value{
    let options=choices.iter().map(|value|json!(value).to_string()).collect::<Vec<_>>().join("|");
    json!({"code":"invalid_value","values":choices,"path":[field],"message":format!("Invalid option: expected one of {options}")})
}
fn range_issue(field:&str,origin:&str,min:bool,limit:i64)->Value{
    let (code,bound,sign,adjective)=if min{("too_small","minimum",">=","small")}else{("too_big","maximum","<=","big")};
    let message=if origin=="string"{format!("Too {adjective}: expected string to have {sign}{limit} characters")}
        else{format!("Too {adjective}: expected {origin} to be {sign}{limit}")};
    let mut result=json!({"origin":origin,"code":code,"inclusive":true,"path":[field],"message":message});
    result[bound]=json!(limit);
    if origin=="int"{result["note"]=json!("Integers must be within the safe integer range.")}
    result
}
fn array_issue(field:&str)->Value{
    json!({"expected":"string","code":"invalid_type","path":[field],"message":"Invalid input: expected string, received array"})
}
fn date_issue(field:&str)->Value{
    const PATTERN:&str=r#"/^(?:(?:\d\d[2468][048]|\d\d[13579][26]|\d\d0[48]|[02468][048]00|[13579][26]00)-02-29|\d{4}-(?:(?:0[13578]|1[02])-(?:0[1-9]|[12]\d|3[01])|(?:0[469]|11)-(?:0[1-9]|[12]\d|30)|(?:02)-(?:0[1-9]|1\d|2[0-8])))T(?:(?:[01]\d|2[0-3]):[0-5]\d(?::[0-5]\d(?:\.\d+)?)?(?:Z))$/"#;
    json!({"origin":"string","code":"invalid_format","format":"datetime","pattern":PATTERN,"path":[field],"message":"Invalid ISO datetime"})
}
fn number_issue(field:&str,raw:f64)->Value{
    if raw.is_nan(){json!({"expected":"number","code":"invalid_type","received":"NaN","path":[field],"message":"Invalid input: expected number, received NaN"})}
    else if !raw.is_finite(){json!({"expected":"number","code":"invalid_type","path":[field],"message":"Invalid input: expected number, received number"})}
    else{json!({"expected":"int","format":"safeint","code":"invalid_type","path":[field],"message":"Invalid input: expected int, received number"})}
}

fn parse_filters(query:Option<&str>)->Result<Filters,Vec<Value>> {
    let mut raw=BTreeMap::<String,Vec<String>>::new();
    for (key,value) in url::form_urlencoded::parse(query.unwrap_or_default().as_bytes()){
        raw.entry(key.into_owned()).or_default().push(value.into_owned());
    }
    let mut errors=Vec::new();
    let mut values=Vec::new();
    for (key,clause,choices) in FILTERS{
        if let Some(items)=raw.get(key){
            if items.len()!=1{errors.push(if choices.is_empty(){array_issue(key)}else{enum_issue(key,choices)});continue}
            let value=&items[0];
            let length=value.encode_utf16().count();
            let error=match key{
                "from"|"to" if !iso_utc(value)=>Some(date_issue(key)),
                "target"|"endpoint" if length==0=>Some(range_issue(key,"string",true,1)),
                "target" if length>100=>Some(range_issue(key,"string",false,100)),
                "endpoint" if length>200=>Some(range_issue(key,"string",false,200)),
                _ if !choices.is_empty()&&!choices.contains(&value.as_str())=>Some(enum_issue(key,choices)),
                _=>None,
            };
            if let Some(error)=error{errors.push(error)}else{values.push((key,clause,value.clone()))}
        }
    }
    let mut integer=|field:&str,default:i64,min:i64,max:i64|{
        const SAFE:i64=9_007_199_254_740_991;
        if let Some(items)=raw.get(field){
            let v=if items.len()==1{js_number(&items[0])}else{f64::NAN};
            let error=if !v.is_finite()||v.fract()!=0.{Some(number_issue(field,v))}
                else if v>SAFE as f64{Some(range_issue(field,"int",false,SAFE))}
                else if v< -(SAFE as f64){Some(range_issue(field,"int",true,-SAFE))}
                else if v<min as f64{Some(range_issue(field,"number",true,min))}
                else if v>max as f64{Some(range_issue(field,"number",false,max))}
                else{None};
            if let Some(error)=error{errors.push(error);default}else{v as i64}
        }else{default}
    };
    let limit=integer("limit",50,1,200);
    let offset=integer("offset",0,0,9_007_199_254_740_991);
    if errors.is_empty(){Ok(Filters{values,limit,offset})}else{Err(errors)}
}
fn json_response(status:StatusCode,payload:Value)->Response{
    Response::builder().status(status).header(header::CONTENT_TYPE,"application/json; charset=utf-8")
        .body(Body::from(payload.to_string())).expect("static response")
}
fn unavailable()->Response{
    json_response(StatusCode::INTERNAL_SERVER_ERROR,json!({"statusCode":500,"error":"Internal Server Error","message":"Internal Server Error"}))
}
#[derive(Clone)]
struct ReadState<A>{admin:A,reader:PgPool,#[cfg(target_os="linux")] artifacts:Option<ArtifactRoot>}
pub fn mount_vpn_tests_read<A:AdminUsersService>(base:Router,admin:A,reader:PgPool,artifacts:Option<ArtifactRoot>,probe_results_enabled:bool)->Router{
    let router=Router::new()
        .route("/api/admin/vpn-tests/runs",get(runs::<A>))
        .route("/api/admin/vpn-tests/runs/:run_id",get(events::<A>))
        .route("/api/admin/vpn-tests/endpoints/:endpoint_id/summary",get(endpoint_summary::<A>));
    #[cfg(target_os="linux")]
    let router=if artifacts.is_some(){router.route("/api/admin/vpn-tests/runs/:run_id/artifact",get(run_artifact::<A>))}else{router};
    #[cfg(target_os="linux")]
    let router=if probe_results_enabled&&artifacts.is_some(){router.route("/api/admin/probe/results",get(probe_results::<A>))}else{router};
    #[cfg(not(target_os="linux"))]
    let _=(artifacts,probe_results_enabled);
    base.merge(router.with_state(ReadState{admin,reader,#[cfg(target_os="linux")] artifacts}))
}
fn parse_days(query:Option<&str>)->Result<i32,()>{
    let values=url::form_urlencoded::parse(query.unwrap_or_default().as_bytes())
        .filter(|(key,_)|key=="days").map(|(_,value)|value.into_owned()).collect::<Vec<_>>();
    match values.as_slice(){
        []=>Ok(3),
        [value]=>{let number=js_number(value);if number.fract()==0.&&(1. ..=30.).contains(&number){Ok(number as i32)}else{Err(())}},
        _=>Err(()),
    }
}
async fn endpoint_summary<A:AdminUsersService>(State(state):State<ReadState<A>>,headers:HeaderMap,Path(id):Path<String>,RawQuery(query):RawQuery)->Response{
    if let Err(response)=admit_admin(&state.admin,&headers).await{return response}
    if id.is_empty()||id.encode_utf16().count()>200{return json_response(StatusCode::BAD_REQUEST,json!({"error":"invalid endpoint id"}))}
    let days=match parse_days(query.as_deref()){Ok(days)=>days,Err(_)=>return json_response(StatusCode::BAD_REQUEST,json!({"error":"invalid days"}))};
    match summary::read_summary(&state.reader,&id,days).await{
        Ok(value)=>json_response(StatusCode::OK,value),Err(_)=>unavailable(),
    }
}
#[cfg(target_os="linux")]
async fn run_artifact<A:AdminUsersService>(State(state):State<ReadState<A>>,headers:HeaderMap,Path(id):Path<String>)->Response{
    if let Err(response)=admit_admin(&state.admin,&headers).await{return response}
    if id.is_empty()||id.encode_utf16().count()>100{return json_response(StatusCode::BAD_REQUEST,json!({"error":"invalid run id"}))}
    let Some(root)=state.artifacts.as_ref()else{return unavailable()};
    use artifact::ArtifactError;
    match artifact::read_artifact(&state.reader,root,&id).await{
        Ok(content)=>Response::builder().status(StatusCode::OK).header(header::CONTENT_TYPE,"application/json; charset=utf-8")
            .body(Body::from(content)).expect("static response"),
        Err(ArtifactError::Outside)=>json_response(StatusCode::FORBIDDEN,json!({"error":"artifact path is outside allowed roots"})),
        Err(ArtifactError::Unavailable|ArtifactError::Limit)=>json_response(StatusCode::NOT_FOUND,json!({"error":"artifact file is unavailable"})),
        Err(ArtifactError::NotFound)=>json_response(StatusCode::NOT_FOUND,json!({"error":"artifact not found"})),
        Err(ArtifactError::Database)=>unavailable(),
    }
}
#[cfg(target_os="linux")]
async fn probe_results<A:AdminUsersService>(State(state):State<ReadState<A>>,headers:HeaderMap,RawQuery(query):RawQuery)->Response{
    if let Err(response)=admit_admin(&state.admin,&headers).await{return response}
    let Some(root)=state.artifacts else{return unavailable()};
    let selected=probe_projection::select(query.as_deref());
    match tokio::task::spawn_blocking(move||artifact::probe::read_results(&root,selected)).await{
        Ok(value)=>json_response(StatusCode::OK,value),Err(_)=>unavailable(),
    }
}
async fn runs<A:AdminUsersService>(State(state):State<ReadState<A>>,headers:HeaderMap,RawQuery(query):RawQuery)->Response{
    if let Err(response)=admit_admin(&state.admin,&headers).await{return response}
    let filters=match parse_filters(query.as_deref()){
        Ok(value)=>value,Err(issues)=>return json_response(StatusCode::BAD_REQUEST,json!({"error":"invalid filters","issues":issues})),
    };
    match read_runs(&state.reader,filters).await{
        Ok(value)=>json_response(StatusCode::OK,value),Err(_)=>unavailable(),
    }
}
async fn events<A:AdminUsersService>(State(state):State<ReadState<A>>,headers:HeaderMap,Path(id):Path<String>)->Response{
    if let Err(response)=admit_admin(&state.admin,&headers).await{return response}
    if id.is_empty()||id.encode_utf16().count()>100{return json_response(StatusCode::BAD_REQUEST,json!({"error":"invalid run id"}))}
    match read_events(&state.reader,&id).await{
        Ok(value)=>json_response(StatusCode::OK,value),Err(_)=>unavailable(),
    }
}
const RUN_COLUMNS:&str=r#"select (to_jsonb(r) || jsonb_build_object(
 'started_at',to_char(r.started_at at time zone 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
 'finished_at',to_char(r.finished_at at time zone 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
 'last_event_at',to_char(r.last_event_at at time zone 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
 'received_at',to_char(r.received_at at time zone 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')))::text,
 count(*) over()::int from vpn_test_runs r"#;
async fn read_runs(pool:&PgPool,filters:Filters)->Result<Value,()>{
    let mut query=QueryBuilder::<Postgres>::new(RUN_COLUMNS);
    for (index,(key,clause,value)) in filters.values.into_iter().enumerate(){
        query.push(if index==0{" where "}else{" and "}).push(clause).push_bind(value);
        if matches!(key,"from"|"to"){query.push("::timestamptz");}
        if key=="endpoint"{query.push(")");}
    }
    query.push(" order by r.started_at desc limit ").push_bind(filters.limit)
        .push(" offset ").push_bind(filters.offset);
    let mut tx=pool.begin().await.map_err(|_|())?;
    sqlx::query("set transaction read only").execute(&mut *tx).await.map_err(|_|())?;
    let rows=query.build_query_as::<(String,i32)>().fetch_all(&mut *tx).await.map_err(|_|())?;
    tx.commit().await.map_err(|_|())?;
    let total=rows.first().map_or(0,|row|row.1);
    let runs=rows.into_iter().map(|(row,_)|serde_json::from_str::<Value>(&row).map_err(|_|())).collect::<Result<Vec<_>,_>>()?;
    Ok(json!({"runs":runs,"total":total}))
}
const EVENT_COLUMNS:&str=r#"select (to_jsonb(e) || jsonb_build_object(
 'event_timestamp',to_char(e.event_timestamp at time zone 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
 'received_at',to_char(e.received_at at time zone 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')))::text
 from (select event_id,run_id,sequence,event_timestamp,event_type,profile,target_id,client,access_method,
 wire_method,host_role,network_class,endpoint_id,stage,payload,received_at from vpn_test_events
 where run_id=$1 order by sequence) e order by e.sequence"#;
async fn read_events(pool:&PgPool,id:&str)->Result<Value,()>{
    let mut tx=pool.begin().await.map_err(|_|())?;
    sqlx::query("set transaction read only").execute(&mut *tx).await.map_err(|_|())?;
    let rows=sqlx::query_scalar::<_,String>(EVENT_COLUMNS).bind(id).fetch_all(&mut *tx).await.map_err(|_|())?;
    tx.commit().await.map_err(|_|())?;
    let events=rows.into_iter().map(|row|serde_json::from_str::<Value>(&row).map_err(|_|())).collect::<Result<Vec<_>,_>>()?;
    Ok(json!({"runId":id,"events":events}))
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn filter_contract(){
        let default=parse_filters(None).unwrap();assert_eq!((default.limit,default.offset),(50,0));
        for query in ["limit=201","client=xray&client=sing-box","from=2026-02-29T00:00:00Z","status=bad","endpoint="]{
            assert!(parse_filters(Some(query)).is_err(),"{query}");
        }
        let filter=parse_filters(Some("client=xray&from=2024-02-29T00:00:00Z&limit=1&offset=2")).unwrap();
        assert_eq!((filter.values.len(),filter.limit,filter.offset),(2,1,2));
    }
}

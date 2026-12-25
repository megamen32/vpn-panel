//! Same PostgreSQL aggregate queries as the existing Node telemetry owner.
//! Pure projection maps server-side numeric columns onto the public wire.
use serde_json::{json,Value};
use sqlx::PgPool;

fn map(row:&Value,id:&str)->Result<Value,()>{
    if row.is_null(){return Ok(json!({"endpointId":id,"score":null,"totalObservations":0,"passed":0,
        "effectiveObservations":0,"endpointFailures":0,"runnerErrors":0,"stages":[]}))}
    let get=|key|row.get(key).cloned().ok_or(());
    let stages=get("stage_stats")?;
    if !stages.as_array().is_some_and(|rows|rows.iter().all(|row|row["stageId"].is_string())){return Err(())}
    Ok(json!({"endpointId":get("endpoint_id")?,"score":get("score")?,
        "totalObservations":get("total_observations")?,"passed":get("passed")?,
        "effectiveObservations":get("effective_observations")?,
        "endpointFailures":get("endpoint_failures")?,"runnerErrors":get("runner_errors")?,"stages":stages}))
}

fn matrix_row(row:&Value,id:&str)->Result<Value,()>{
    let mut result=map(row,id)?;
    for (wire,column) in [("targetId","target_id"),("networkClass","network_class"),
        ("client","client"),("accessMethod","access_method"),("wireMethod","wire_method"),("hostRole","host_role")]{
        result[wire]=row.get(column).cloned().ok_or(())?;
    }
    Ok(result)
}
pub(super) async fn read_summary(pool:&PgPool,id:&str,days:i32)->Result<Value,()>{
    let summary_sql=format!("select to_jsonb(q)::text from ({}) q",include_str!("summary.sql"));
    let matrix_sql=format!("select to_jsonb(q)::text from ({}) q",include_str!("matrix.sql"));
    let mut tx=pool.begin().await.map_err(|_|())?;
    sqlx::query("set transaction isolation level repeatable read read only")
        .execute(&mut *tx).await.map_err(|_|())?;
    let summary=sqlx::query_scalar::<_,String>(&summary_sql).bind(id).bind(days)
        .fetch_optional(&mut *tx).await.map_err(|_|())?;
    let rows=sqlx::query_scalar::<_,String>(&matrix_sql).bind(id).bind(days)
        .fetch_all(&mut *tx).await.map_err(|_|())?;
    tx.commit().await.map_err(|_|())?;
    let summary=summary.map(|row|serde_json::from_str::<Value>(&row).map_err(|_|())).transpose()?.unwrap_or(Value::Null);
    let matrix=rows.into_iter().map(|row|{
        let decoded=serde_json::from_str::<Value>(&row).map_err(|_|())?;
        matrix_row(&decoded,id)
    }).collect::<Result<Vec<_>,_>>()?;
    Ok(json!({"endpointId":id,"windowDays":days,"summary":map(&summary,id)?,"matrix":matrix}))
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn no_observations(){assert_eq!(map(&Value::Null,"e").unwrap()["score"],Value::Null);}
}

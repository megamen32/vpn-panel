//! Transaction-only native lifecycle effects. No retries or uncertain success.
use crate::account_lifecycle::PreparedCreate;
use sqlx::{PgPool, Postgres, Transaction};

pub(crate) enum ResultState<T> {
    Committed(T),
    NotFound,
    Conflict,
    Unavailable,
    CommitUnknown,
}
fn safe_conflict(e: &sqlx::Error) -> bool {
    e.as_database_error()
        .and_then(|d| d.code())
        .is_some_and(|c| matches!(c.as_ref(), "23505" | "23503" | "23514" | "40001" | "40P01"))
}
async fn abort<T>(tx: Transaction<'_, Postgres>, error: sqlx::Error) -> ResultState<T> {
    let conflict = safe_conflict(&error);
    if tx.rollback().await.is_err() {
        ResultState::Unavailable
    } else if conflict {
        ResultState::Conflict
    } else {
        ResultState::Unavailable
    }
}
async fn commit<T>(tx: Transaction<'_, Postgres>, value: T) -> ResultState<T> {
    match tx.commit().await {
        Ok(()) => ResultState::Committed(value),
        Err(e)
            if e.as_database_error()
                .and_then(|d| d.code())
                .is_some_and(|c| c == "40001") =>
        {
            ResultState::Conflict
        }
        Err(_) => ResultState::CommitUnknown,
    }
}
pub(crate) async fn create(pool: &PgPool, p: PreparedCreate) -> ResultState<()> {
    let mut tx = match pool.begin().await {
        Ok(tx) => tx,
        Err(_) => return ResultState::Unavailable,
    };
    let account=match sqlx::query_scalar::<_,i64>("insert into public.accounts(login,display_name,password_hash,role) values($1,$2,$3,'user') returning id").bind(&p.login).bind(&p.display_name).bind(&p.password_hash).fetch_one(&mut *tx).await{Ok(v)=>v,Err(e)=>return abort(tx,e).await};
    let client=match sqlx::query_scalar::<_,i64>("insert into public.vpn_clients(account_id,xray_uuid) values($1,($2::text)::uuid) returning id").bind(account).bind(&p.xray_uuid).fetch_one(&mut *tx).await{Ok(v)=>v,Err(e)=>return abort(tx,e).await};
    if let Err(e) =
        sqlx::query("insert into public.subscription_tokens(client_id,token) values($1,$2)")
            .bind(client)
            .bind(&p.token)
            .execute(&mut *tx)
            .await
    {
        return abort(tx, e).await;
    }
    for id in &p.endpoint_ids {
        if let Err(e)=sqlx::query("insert into public.client_profiles(client_id,endpoint_id) values($1,$2) on conflict do nothing").bind(client).bind(id).execute(&mut *tx).await{return abort(tx,e).await}
    }
    if let Err(e)=sqlx::query("insert into public.client_profiles(client_id,endpoint_id) select $1,e.id from public.endpoints e where e.enabled=true on conflict(client_id,endpoint_id) do nothing").bind(client).execute(&mut *tx).await{return abort(tx,e).await}
    commit(tx, ()).await
}
pub(crate) async fn rotate(pool: &PgPool, account: i64, token: String) -> ResultState<String> {
    let mut tx = match pool.begin().await {
        Ok(tx) => tx,
        Err(_) => return ResultState::Unavailable,
    };
    if let Err(e) = sqlx::query("SET TRANSACTION ISOLATION LEVEL SERIALIZABLE")
        .execute(&mut *tx)
        .await
    {
        return abort(tx, e).await;
    }
    let client=match sqlx::query_scalar::<_,i64>("select vc.id from public.vpn_clients vc join public.accounts a on a.id=vc.account_id where a.id=$1 and a.role='user'").bind(account).fetch_optional(&mut *tx).await{
  Ok(Some(v))=>v,Ok(None)=>return if tx.rollback().await.is_ok(){ResultState::NotFound}else{ResultState::Unavailable},Err(e)=>return abort(tx,e).await
 };
    if let Err(e) =
        sqlx::query("update public.subscription_tokens set enabled=false where client_id=$1")
            .bind(client)
            .execute(&mut *tx)
            .await
    {
        return abort(tx, e).await;
    }
    if let Err(e) =
        sqlx::query("insert into public.subscription_tokens(client_id,token) values($1,$2)")
            .bind(client)
            .bind(&token)
            .execute(&mut *tx)
            .await
    {
        return abort(tx, e).await;
    }
    commit(tx, token).await
}

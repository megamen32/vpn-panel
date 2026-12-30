//! Where the shared site rules are kept: one row for an account. Who follows
//! whom is known only to the computers of the followers.
use super::UNAVAILABLE;
use axum::http::StatusCode;
use bez_platform::policy::follow::{AuthorId, Publication};
use rand::Rng;
use serde_json::Value;
use sqlx::PgPool;

type Reply<T> = Result<T, StatusCode>;

fn broken<E>(_: E) -> StatusCode {
    UNAVAILABLE
}

/// The ID of an account, made at the first question.
pub(super) async fn own_id(db: &PgPool, account: i64) -> Reply<AuthorId> {
    let fresh = AuthorId::from_random(rand::rngs::OsRng.gen());
    // The empty update gives the row back also when it was already there.
    let id: String = sqlx::query_scalar(
        "INSERT INTO shared_policies(account_id,id) VALUES($1,$2)
         ON CONFLICT(account_id) DO UPDATE SET id=shared_policies.id RETURNING id",
    )
    .bind(account)
    .bind(fresh.as_str())
    .fetch_one(db)
    .await
    .map_err(broken)?;
    AuthorId::read(&id).ok_or(UNAVAILABLE)
}

pub(super) async fn active(db: &PgPool, account: i64) -> Reply<bool> {
    sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM shared_policies WHERE account_id=$1 AND policy IS NOT NULL)",
    )
    .bind(account)
    .fetch_one(db)
    .await
    .map_err(broken)
}

/// Rules of a switched off account are not given out.
pub(super) async fn read(db: &PgPool, id: &AuthorId) -> Reply<Option<Publication>> {
    let row: Option<(Option<String>, i64, Option<String>)> = sqlx::query_as(
        "SELECT s.name,s.revision,s.policy::text FROM shared_policies s
         JOIN accounts a ON a.id=s.account_id WHERE s.id=$1 AND a.enabled",
    )
    .bind(id.as_str())
    .fetch_optional(db)
    .await
    .map_err(broken)?;
    row.map(|(name, revision, policy)| {
        Ok(Publication {
            id: id.clone(),
            name,
            revision: u64::try_from(revision).map_err(broken)?,
            policy: policy
                .map(|text| serde_json::from_str(&text))
                .transpose()
                .map_err(broken)?,
        })
    })
    .transpose()
}

/// Keeps the rules, or takes them back with `None`. The ID stays the same.
pub(super) async fn keep(
    db: &PgPool,
    account: i64,
    name: Option<&str>,
    policy: Option<&Value>,
) -> Reply<AuthorId> {
    let id = own_id(db, account).await?;
    sqlx::query(
        "UPDATE shared_policies SET name=$2,policy=$3::jsonb,revision=revision+1,updated_at=now()
         WHERE account_id=$1 AND (name,policy) IS DISTINCT FROM ($2,$3::jsonb)",
    )
    .bind(account)
    .bind(name)
    .bind(policy.map(Value::to_string))
    .execute(db)
    .await
    .map_err(broken)?;
    Ok(id)
}

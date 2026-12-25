//! SQLx implementation of the detached account transaction port.
//! The caller owns the primary pool. This module has no DSN or connection setup.
use crate::account_pg_port::{
    BoundQuery, PgAccountDriver, PgAccountTransaction, PgBind, BACKFILL_ENABLED,
    DELETE_UNSELECTED_PRIVATE, INSERT_SELECTED, LOCK_CLIENT, LOCK_USER, UPDATE_ACCOUNT,
    UPDATE_CLIENT,
};
use sqlx::{postgres::PgArguments, query::Query, PgPool, Postgres, Row, Transaction};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SqlxAccountError {
    Begin,
    InvalidStatement,
    InvalidId,
    InvalidBinding,
    Lookup,
    AmbiguousTarget,
    Write,
    Commit,
    Rollback,
}

pub struct SqlxAccountDriver {
    pool: PgPool,
}

impl SqlxAccountDriver {
    pub fn from_primary(pool: PgPool) -> Self {
        Self { pool }
    }
}

pub struct SqlxAccountTransaction {
    tx: Transaction<'static, Postgres>,
}

impl PgAccountDriver for SqlxAccountDriver {
    type Error = SqlxAccountError;
    type Transaction = SqlxAccountTransaction;

    async fn begin(&self) -> Result<Self::Transaction, Self::Error> {
        let tx = self
            .pool
            .begin()
            .await
            .map_err(|_| SqlxAccountError::Begin)?;
        Ok(SqlxAccountTransaction { tx })
    }
}

// Do not SELECT password_hash merely to keep its old value. The detached
// operation retains its known semantic statement; the boundary picks one of
// two equivalent fixed commands with typed bindings, never dynamic SQL.
const UPDATE_NO_PASSWORD:&str="update accounts set login=coalesce($2,login),display_name=coalesce($3,display_name),enabled=coalesce($4,enabled),updated_at=now() where id=$1 and role='user'";
const UPDATE_NEW_PASSWORD:&str="update accounts set login=coalesce($2,login),display_name=coalesce($3,display_name),password_hash=$4,enabled=coalesce($5,enabled),updated_at=now() where id=$1 and role='user'";

/// All approved statements bind a BIGINT account/client ID first, although
/// the public repository projection represents IDs as text. No dynamic SQL.
fn bound<'q>(
    q: BoundQuery<'q>,
    lookup: bool,
) -> Result<Query<'q, Postgres, PgArguments>, SqlxAccountError> {
    let [PgBind::Text(id), rest @ ..] = q.args else {
        return Err(SqlxAccountError::InvalidBinding);
    };
    let id = id.parse::<i64>().map_err(|_| SqlxAccountError::InvalidId)?;
    let query = sqlx::query(q.statement).bind(id);
    match (lookup, q.statement, rest) {
        (true, LOCK_USER | LOCK_CLIENT, []) => Ok(query),
        (
            false,
            UPDATE_ACCOUNT,
            [PgBind::NullableText(login), PgBind::NullableText(display), PgBind::NullableText(hash), PgBind::NullableBool(enabled)],
        ) => Ok(match hash {
            Some(hash)=>sqlx::query(UPDATE_NEW_PASSWORD).bind(id).bind(*login).bind(*display).bind(*hash).bind(*enabled),
            None=>sqlx::query(UPDATE_NO_PASSWORD).bind(id).bind(*login).bind(*display).bind(*enabled),
        }),
        (false, UPDATE_CLIENT, [PgBind::Bool(enabled)]) => Ok(query.bind(*enabled)),
        (false, DELETE_UNSELECTED_PRIVATE, [PgBind::TextArray(ids)]) => Ok(query.bind(*ids)),
        (false, INSERT_SELECTED, [PgBind::Text(id)]) => Ok(query.bind(*id)),
        (false, BACKFILL_ENABLED, []) => Ok(query),
        (true, LOCK_USER | LOCK_CLIENT, _)
        | (
            false,
            UPDATE_ACCOUNT
            | UPDATE_CLIENT
            | DELETE_UNSELECTED_PRIVATE
            | INSERT_SELECTED
            | BACKFILL_ENABLED,
            _,
        ) => Err(SqlxAccountError::InvalidBinding),
        _ => Err(SqlxAccountError::InvalidStatement),
    }
}

impl PgAccountTransaction for SqlxAccountTransaction {
    type Error = SqlxAccountError;

    async fn optional_text(&mut self, q: BoundQuery<'_>) -> Result<Option<String>, Self::Error> {
        let rows = bound(q, true)?
            .fetch_all(&mut *self.tx)
            .await
            .map_err(|_| SqlxAccountError::Lookup)?;
        match rows.as_slice() {
            [] => Ok(None),
            [only] => only
                .try_get::<String, _>(0)
                .map(Some)
                .map_err(|_| SqlxAccountError::Lookup),
            _ => Err(SqlxAccountError::AmbiguousTarget),
        }
    }

    async fn execute(&mut self, q: BoundQuery<'_>) -> Result<u64, Self::Error> {
        let result = bound(q, false)?
            .execute(&mut *self.tx)
            .await
            .map_err(|_| SqlxAccountError::Write)?;
        Ok(result.rows_affected())
    }

    async fn commit(self) -> Result<(), Self::Error> {
        self.tx.commit().await.map_err(|_| SqlxAccountError::Commit)
    }

    async fn rollback(self) -> Result<(), Self::Error> {
        self.tx
            .rollback()
            .await
            .map_err(|_| SqlxAccountError::Rollback)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::Execute;

    #[test]
    fn password_branch_does_not_read_existing_hash(){
        for (hash,expected) in [(None,UPDATE_NO_PASSWORD),(Some("synthetic-envelope"),UPDATE_NEW_PASSWORD)]{
            let args=[PgBind::Text("1"),PgBind::NullableText(None),PgBind::NullableText(None),PgBind::NullableText(hash),PgBind::NullableBool(None)];
            let query=bound(BoundQuery{statement:UPDATE_ACCOUNT,args:&args},false).unwrap();
            assert_eq!(query.sql(),expected);
            assert!(!query.sql().contains("coalesce($4,password_hash)"));
        }
    }

    #[test]
    fn only_known_transaction_statements_and_exact_binding_shapes() {
        let id = [PgBind::Text("9001")];
        let query = |statement| BoundQuery {
            statement,
            args: &id,
        };
        assert_eq!(bound(query(LOCK_USER), true).ok().unwrap().sql(), LOCK_USER);
        assert!(matches!(
            bound(query(LOCK_USER), false),
            Err(SqlxAccountError::InvalidStatement)
        ));
        assert!(matches!(
            bound(query(UPDATE_CLIENT), false),
            Err(SqlxAccountError::InvalidBinding)
        ));
        assert!(matches!(
            bound(query("select 1"), true),
            Err(SqlxAccountError::InvalidStatement)
        ));
        let wrong_id = [PgBind::Text("fixture-not-a-bigint")];
        assert!(matches!(
            bound(
                BoundQuery {
                    statement: LOCK_CLIENT,
                    args: &wrong_id
                },
                true
            ),
            Err(SqlxAccountError::InvalidId)
        ));
        let endpoint = [PgBind::Text("9001"), PgBind::Text("fixture-endpoint")];
        assert_eq!(
            bound(
                BoundQuery {
                    statement: INSERT_SELECTED,
                    args: &endpoint
                },
                false
            )
            .ok()
            .unwrap()
            .sql(),
            INSERT_SELECTED
        );
    }
}

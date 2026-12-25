//! Detached SQLx bridge for verified panel session issuance.
//! The caller owns the pool and security configuration; no connections are created here.
use crate::session_admission::{
    Role, SessionId, SessionIssuer, SessionPrincipal, SESSION_TOKEN_BYTES, SESSION_TTL_SECONDS,
};
use sqlx::PgPool;
use std::future::Future;

/// Keep the existing database-calendar TTL. PostgreSQL interval days and a
/// fixed number of seconds need not be equivalent across timezone transitions.
const INSERT_SESSION: &str = r#"insert into sessions (id, account_id, expires_at)
values ($1, $2, now() + interval '30 days')"#;

pub trait TrustedSessionAuthority {
    type Error;

    /// Delegates to the established exact-role credential verifier, including
    /// its existing dummy-verification policy for missing/disabled accounts.
    fn verify_for_role(
        &self,
        login: &str,
        password: &str,
        role: Role,
    ) -> impl Future<Output = Result<Option<SessionPrincipal>, Self::Error>>;

    /// Existing secure random source; caller must never log returned bytes.
    fn new_session_token(&self, random_bytes: usize) -> Result<String, Self::Error>;
}

/// Do not expose verifier and database diagnostic strings or credentials.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionIssuePgError {
    Verify,
    Token,
    ExpiryMismatch,
    InvalidPrincipal,
    Insert,
    UnexpectedRows,
}

pub struct SqlxSessionIssuer<A> {
    pool: PgPool,
    authority: A,
}

impl<A> SqlxSessionIssuer<A> {
    pub fn from_pool(pool: PgPool, authority: A) -> Self {
        Self { pool, authority }
    }
}

/// Not Debug or serializable: retains the session ID only until binding.
struct BoundSessionInsert<'a> {
    session_id: &'a str,
    account_id: i64,
}

fn prepare_insert<'a>(
    session_id: &'a str,
    account_id: &str,
    ttl_seconds: u32,
) -> Result<BoundSessionInsert<'a>, SessionIssuePgError> {
    if ttl_seconds != SESSION_TTL_SECONDS {
        return Err(SessionIssuePgError::ExpiryMismatch);
    }
    if session_id.is_empty() {
        return Err(SessionIssuePgError::Token);
    }
    let account_id = account_id
        .parse::<i64>()
        .map_err(|_| SessionIssuePgError::InvalidPrincipal)?;
    Ok(BoundSessionInsert {
        session_id,
        account_id,
    })
}

fn check_insert_count(count: u64) -> Result<(), SessionIssuePgError> {
    if count == 1 {
        Ok(())
    } else {
        Err(SessionIssuePgError::UnexpectedRows)
    }
}

impl<A: TrustedSessionAuthority> SessionIssuer for SqlxSessionIssuer<A> {
    type Error = SessionIssuePgError;

    async fn verify_for_role(
        &self,
        login: &str,
        password: &str,
        role: Role,
    ) -> Result<Option<SessionPrincipal>, Self::Error> {
        self.authority
            .verify_for_role(login, password, role)
            .await
            .map_err(|_| SessionIssuePgError::Verify)
    }

    fn new_session_token(&self, bytes: usize) -> Result<String, Self::Error> {
        if bytes != SESSION_TOKEN_BYTES {
            return Err(SessionIssuePgError::Token);
        }
        let token = self
            .authority
            .new_session_token(bytes)
            .map_err(|_| SessionIssuePgError::Token)?;
        if token.is_empty() {
            Err(SessionIssuePgError::Token)
        } else {
            Ok(token)
        }
    }

    async fn insert_session(
        &self,
        id: SessionId<'_>,
        account_id: &str,
        ttl_seconds: u32,
    ) -> Result<(), Self::Error> {
        let q = prepare_insert(id.as_parameter(), account_id, ttl_seconds)?;
        let result = sqlx::query(INSERT_SESSION)
            .bind(q.session_id)
            .bind(q.account_id)
            .execute(&self.pool)
            .await
            .map_err(|_| SessionIssuePgError::Insert)?;
        check_insert_count(result.rows_affected())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_bound_session_id_bigint_identity_and_calendar_ttl() {
        let q = prepare_insert("fixture-session", "9001", 2_592_000)
            .ok()
            .expect("synthetic bind");
        assert_eq!(q.session_id, "fixture-session");
        assert_eq!(q.account_id, 9001);
        assert!(INSERT_SESSION.contains("($1, $2, now() + interval '30 days')"));
        assert!(!INSERT_SESSION.contains(q.session_id));
        assert!(matches!(
            prepare_insert("", "9001", 2_592_000),
            Err(SessionIssuePgError::Token)
        ));
        assert!(matches!(
            prepare_insert("fixture-session", "invalid", 2_592_000),
            Err(SessionIssuePgError::InvalidPrincipal)
        ));
        assert!(matches!(
            prepare_insert("fixture-session", "9001", 29),
            Err(SessionIssuePgError::ExpiryMismatch)
        ));
    }

    #[test]
    fn cannot_issue_cookie_when_row_count_is_not_exactly_one() {
        assert_eq!(check_insert_count(1), Ok(()));
        for count in [0, 2] {
            assert_eq!(
                check_insert_count(count),
                Err(SessionIssuePgError::UnexpectedRows)
            );
        }
    }
}

//! SQLx bridge for the panel's existing session lookup and revocation boundary.
//! The caller owns the pool and its TLS configuration; this module never connects.
use crate::session_admission::{Role, SessionId, SessionPrincipal, SessionStore};
use sqlx::PgPool;

const FIND_ELIGIBLE_SESSION: &str = r#"select a.id::text, a.role::text
from sessions s
join accounts a on a.id = s.account_id
where s.id = $1 and s.expires_at > now() and a.enabled = true"#;
const REVOKE_SESSION: &str = "delete from sessions where id = $1";

/// Errors are deliberately opaque: database diagnostic text may carry row values.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionPgError {
    Lookup,
    InvalidRole,
    Revoke,
}

#[derive(Clone)]
pub struct SqlxSessionStore {
    pool: PgPool,
}

impl SqlxSessionStore {
    pub fn from_pool(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl SessionStore for SqlxSessionStore {
    type Error = SessionPgError;

    async fn find_eligible(
        &self,
        id: SessionId<'_>,
    ) -> Result<Option<SessionPrincipal>, Self::Error> {
        let row: Option<(String, String)> = sqlx::query_as(FIND_ELIGIBLE_SESSION)
            .bind(id.as_parameter())
            .fetch_optional(&self.pool)
            .await
            .map_err(|_| SessionPgError::Lookup)?;
        row.map(|(account_id, role)| {
            let role = match role.as_str() {
                "admin" => Role::Admin,
                "user" => Role::User,
                _ => return Err(SessionPgError::InvalidRole),
            };
            Ok(SessionPrincipal { account_id, role })
        })
        .transpose()
    }

    async fn revoke(&self, id: SessionId<'_>) -> Result<(), Self::Error> {
        sqlx::query(REVOKE_SESSION)
            .bind(id.as_parameter())
            .execute(&self.pool)
            .await
            .map_err(|_| SessionPgError::Revoke)?;
        Ok(())
    }
}

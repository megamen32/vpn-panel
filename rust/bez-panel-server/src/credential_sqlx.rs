//! Role-bound credential projection for the SQLx session issuer.
//! The existing password verifier and secure generator are supplied by the owner.
use crate::session_admission::{Role, SessionPrincipal};
use crate::session_issuance_sqlx::TrustedSessionAuthority;
use sqlx::PgPool;
use std::future::Future;

const SELECT_CREDENTIAL: &str = r#"select id::text, role::text, enabled, password_hash
from accounts where login = $1 and role = $2"#;

pub trait VettedPasswordVerification {
    type Error;

    fn verify(
        &self,
        supplied: &str,
        existing_hash: &str,
    ) -> impl Future<Output = Result<bool, Self::Error>>;

    /// Use the same vetted primitive and equivalent work as an existing
    /// configured password hash. No implementation here changes hash formats.
    fn verify_dummy(&self, supplied: &str) -> impl Future<Output = Result<(), Self::Error>>;
}

pub trait SecureSessionTokenSource {
    type Error;

    fn generate(&self, random_bytes: usize) -> Result<String, Self::Error>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CredentialAdapterError {
    Lookup,
    Verify,
    Token,
}

pub struct SqlxCredentialAuthority<V, T> {
    pool: PgPool,
    verifier: V,
    token: T,
}

impl<V, T> SqlxCredentialAuthority<V, T> {
    pub fn from_primary(pool: PgPool, verifier: V, token: T) -> Self {
        Self {
            pool,
            verifier,
            token,
        }
    }
}

/// No Debug/Display or public credential fields.
struct CredentialRow {
    account_id: String,
    role: String,
    enabled: bool,
    password_hash: String,
}

fn role_literal(role: Role) -> &'static str {
    match role {
        Role::Admin => "admin",
        Role::User => "user",
    }
}

fn eligible(row: Option<CredentialRow>, role: Role) -> Option<CredentialRow> {
    row.filter(|candidate| candidate.enabled && candidate.role == role_literal(role))
}

impl<V: VettedPasswordVerification, T: SecureSessionTokenSource> TrustedSessionAuthority
    for SqlxCredentialAuthority<V, T>
{
    type Error = CredentialAdapterError;

    async fn verify_for_role(
        &self,
        login: &str,
        password: &str,
        role: Role,
    ) -> Result<Option<SessionPrincipal>, Self::Error> {
        let row: Option<(String, String, bool, String)> = sqlx::query_as(SELECT_CREDENTIAL)
            .bind(login)
            .bind(role_literal(role))
            .fetch_optional(&self.pool)
            .await
            .map_err(|_| CredentialAdapterError::Lookup)?;
        let row = row.map(|(account_id, role, enabled, password_hash)| CredentialRow {
            account_id,
            role,
            enabled,
            password_hash,
        });
        let Some(row) = eligible(row, role) else {
            self.verifier
                .verify_dummy(password)
                .await
                .map_err(|_| CredentialAdapterError::Verify)?;
            return Ok(None);
        };
        let verified = self
            .verifier
            .verify(password, &row.password_hash)
            .await
            .map_err(|_| CredentialAdapterError::Verify)?;
        Ok(verified.then_some(SessionPrincipal {
            account_id: row.account_id,
            role,
        }))
    }

    fn new_session_token(&self, bytes: usize) -> Result<String, Self::Error> {
        self.token
            .generate(bytes)
            .map_err(|_| CredentialAdapterError::Token)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_enabled_exact_role_uses_existing_verifier_path() {
        let row = |role: &str, enabled| CredentialRow {
            account_id: "9001".into(),
            role: role.into(),
            enabled,
            password_hash: "opaque-fixture-marker".into(),
        };
        assert!(eligible(None, Role::Admin).is_none());
        assert!(eligible(Some(row("user", false)), Role::User).is_none());
        assert!(eligible(Some(row("user", true)), Role::Admin).is_none());
        assert!(eligible(Some(row("unrecognized", true)), Role::Admin).is_none());
        assert!(eligible(Some(row("user", true)), Role::User).is_some());
        assert!(eligible(Some(row("admin", true)), Role::Admin).is_some());
        assert!(SELECT_CREDENTIAL.contains("where login = $1 and role = $2"));
    }
}

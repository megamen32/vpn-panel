//! Installed-login composition for an expressly configured, dedicated SQL role.
//! The caller owns the connection, and this module is never mounted by default.
use axum::Router;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use sqlx::PgPool;
use std::sync::Arc;
use tokio::sync::Semaphore;

use crate::{
    credential_sqlx::{SecureSessionTokenSource, SqlxCredentialAuthority, VettedPasswordVerification},
    legacy_node_scrypt::verify_password,
    session_admission::{issue_session, Role, SessionIssue, SESSION_TOKEN_BYTES},
    session_issuance_sqlx::SqlxSessionIssuer,
    session_login_http::{mount_session_logins, SessionLoginService},
};

const DUMMY_NODE_ENVELOPE: &str = concat!(
    "scrypt$00000000000000000000000000000000$",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
);
const MAX_BLOCKING_VERIFICATIONS: usize = 4;

// Match only the column access performed by SqlxCredentialAuthority and
// SqlxSessionIssuer. The login role must not acquire admin or logout writes.
const SCOPED_ROLE: &str = r#"
select exists(
  select 1 from pg_catalog.pg_roles
  where rolname = current_user and not rolsuper and not rolcreaterole and not rolbypassrls
)
and has_column_privilege('accounts','id','SELECT')
and has_column_privilege('accounts','login','SELECT')
and has_column_privilege('accounts','role','SELECT')
and has_column_privilege('accounts','enabled','SELECT')
and has_column_privilege('accounts','password_hash','SELECT')
and has_column_privilege('sessions','id','INSERT')
and has_column_privilege('sessions','account_id','INSERT')
and has_column_privilege('sessions','expires_at','INSERT')
and not has_any_column_privilege('accounts','INSERT,UPDATE')
and not has_table_privilege('accounts','DELETE,TRUNCATE')
and not has_any_column_privilege('sessions','SELECT,UPDATE')
and not has_table_privilege('sessions','DELETE,TRUNCATE')
"#;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LoginRuntimeError {
    Role,
}

struct NodeVerifier(Arc<Semaphore>);
impl NodeVerifier {
    async fn check(&self, supplied: &str, record: &str) -> Result<bool, ()> {
        let permit = self.0.clone().acquire_owned().await.map_err(|_| ())?;
        let supplied = supplied.to_owned();
        let record = record.to_owned();
        tokio::task::spawn_blocking(move || {
            // Do not release the process-wide permit while a cancelled
            // request's blocking worker still owns the verification.
            let _permit = permit;
            verify_password(&supplied, &record).map_err(|_| ())
        })
        .await
        .map_err(|_| ())?
    }
}

impl VettedPasswordVerification for NodeVerifier {
    type Error = ();

    async fn verify(&self, supplied: &str, existing_hash: &str) -> Result<bool, ()> {
        self.check(supplied, existing_hash).await
    }

    async fn verify_dummy(&self, supplied: &str) -> Result<(), ()> {
        // Use the exact same fixed Node dummy envelope and real KDF.
        self.check(supplied, DUMMY_NODE_ENVELOPE).await.map(|_| ())
    }
}

struct OsToken;
impl SecureSessionTokenSource for OsToken {
    type Error = ();

    fn generate(&self, random_bytes: usize) -> Result<String, ()> {
        if random_bytes != SESSION_TOKEN_BYTES {
            return Err(());
        }
        let mut bytes = [0; SESSION_TOKEN_BYTES];
        getrandom::getrandom(&mut bytes).map_err(|_| ())?;
        Ok(URL_SAFE_NO_PAD.encode(bytes))
    }
}

type Issuer = SqlxSessionIssuer<SqlxCredentialAuthority<NodeVerifier, OsToken>>;

#[derive(Clone)]
struct LiveLogin(Arc<Issuer>);

impl SessionLoginService for LiveLogin {
    async fn issue(&self, role: Role, login: &str, password: &str) -> Result<SessionIssue, ()> {
        issue_session(self.0.as_ref(), role, login, password).await.map_err(|_| ())
    }
}

pub async fn mount_scoped_session_login(
    base: Router,
    separate_login_pool: PgPool,
) -> Result<Router, LoginRuntimeError> {
    let scoped = sqlx::query_scalar::<_, bool>(SCOPED_ROLE)
        .fetch_one(&separate_login_pool)
        .await
        .map_err(|_| LoginRuntimeError::Role)?;
    if !scoped {
        return Err(LoginRuntimeError::Role);
    }
    let verifier = NodeVerifier(Arc::new(Semaphore::new(MAX_BLOCKING_VERIFICATIONS)));
    let authority = SqlxCredentialAuthority::from_primary(separate_login_pool.clone(), verifier, OsToken);
    let issue = SqlxSessionIssuer::from_pool(separate_login_pool, authority);
    Ok(mount_session_logins(base, LiveLogin(Arc::new(issue))))
}

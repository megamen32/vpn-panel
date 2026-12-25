//! Native SmartDNS client mutation over distinct qualified role. Existing
//! disposable fixture remains strictly fenced; one canonical CTE shared.
use sqlx::PgPool;

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Mutation {
    Generate([u8; 24]),
    Toggle(bool),
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    Updated,
    MissingUser,
    MissingClient,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Scope,
    Unavailable,
}

/// Node randomBytes(24).toString("hex") representation. Entropy is supplied
/// by the eventual owner at its effect boundary (fixture uses fixed bytes).
pub fn client_id(bytes: &[u8; 24]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    bytes
        .iter()
        .flat_map(|byte| {
            [
                char::from(HEX[usize::from(byte >> 4)]),
                char::from(HEX[usize::from(byte & 15)]),
            ]
        })
        .collect()
}
pub fn parse_toggle(body: &serde_json::Value) -> Option<bool> {
    match body.get("enabled")?.as_str()? {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

fn outcome(found_user: bool, changed: bool) -> Outcome {
    if changed {
        Outcome::Updated
    } else if found_user {
        Outcome::MissingClient
    } else {
        Outcome::MissingUser
    }
}

// The Node getUser route requires a user and client, regardless of enabled.
// A single statement combines that fence and mutation; no read of client_id,
// subscription tokens, password hashes, profile secret or unrelated account.
const GENERATE: &str = r#"
with target as materialized (
    select a.id from accounts a where a.id=$1 and a.role='user'
      and exists(select 1 from vpn_clients vc where vc.account_id=a.id)
), changed as (
    insert into smart_dns_clients(account_id,client_id,enabled,updated_at)
      select id,$2,true,now() from target
    on conflict(account_id) do update set client_id=$2,enabled=true,updated_at=now()
    returning account_id
)
select exists(select 1 from target),exists(select 1 from changed)
"#;
const TOGGLE: &str = r#"
with target as materialized (
    select a.id from accounts a where a.id=$1 and a.role='user'
      and exists(select 1 from vpn_clients vc where vc.account_id=a.id)
), changed as (
    update smart_dns_clients s set enabled=$2,updated_at=now()
    from target where s.account_id=target.id returning s.account_id
)
select exists(select 1 from target),exists(select 1 from changed)
"#;

const FIXTURE_SCOPE: &str = r#"
select current_user='rank_fixture_dns_writer'
 and current_database()='postgres'
 and current_setting('listen_addresses')=''
 and inet_server_addr() is null and inet_client_addr() is null
 and current_setting('default_transaction_read_only')='off'
 and exists(select 1 from pg_catalog.pg_roles where rolname=current_user
   and not rolsuper and not rolcreaterole and not rolreplication and not rolbypassrls)
 and has_column_privilege('accounts','id','SELECT')
 and has_column_privilege('accounts','role','SELECT')
 and not has_any_column_privilege('accounts','INSERT,UPDATE')
 and not has_table_privilege('accounts','DELETE,TRUNCATE')
 and has_column_privilege('vpn_clients','account_id','SELECT')
 and not has_any_column_privilege('vpn_clients','INSERT,UPDATE')
 and not has_table_privilege('vpn_clients','DELETE,TRUNCATE')
 and has_column_privilege('smart_dns_clients','account_id','SELECT')
 and has_column_privilege('smart_dns_clients','account_id','INSERT')
 and not has_column_privilege('smart_dns_clients','client_id','SELECT')
 and not has_column_privilege('smart_dns_clients','enabled','SELECT')
 and has_column_privilege('smart_dns_clients','client_id','INSERT')
 and has_column_privilege('smart_dns_clients','client_id','UPDATE')
 and has_column_privilege('smart_dns_clients','enabled','INSERT')
 and has_column_privilege('smart_dns_clients','enabled','UPDATE')
 and has_column_privilege('smart_dns_clients','updated_at','INSERT')
 and has_column_privilege('smart_dns_clients','updated_at','UPDATE')
 and not has_column_privilege('smart_dns_clients','account_id','UPDATE')
 and not has_column_privilege('smart_dns_clients','created_at','INSERT,UPDATE')
 and not has_table_privilege('smart_dns_clients','DELETE,TRUNCATE')
 and not has_any_column_privilege('subscription_tokens','SELECT,INSERT,UPDATE')
 and not has_table_privilege('subscription_tokens','DELETE,TRUNCATE')
"#;

#[cfg(unix)]
fn fixture_options(pool: &PgPool) -> bool {
    use std::{fs, os::unix::fs::FileTypeExt, path::Path};
    let options = pool.connect_options();
    let Some(socket) = options.get_socket() else {
        return false;
    };
    let Some(root) = socket.parent() else {
        return false;
    };
    options.get_port() == 55443
        && socket.file_name() == Some(std::ffi::OsStr::new("s"))
        && root.parent() == Some(Path::new("/tmp"))
        && root
            .file_name()
            .is_some_and(|value| value.to_string_lossy().starts_with("bezvpn-rank-pg."))
        && root.canonicalize().ok().as_deref() == Some(root)
        && fs::symlink_metadata(root.join(".bezvpn-disposable-rank-pg"))
            .is_ok_and(|meta| meta.is_file())
        && fs::symlink_metadata(socket.join(".s.PGSQL.55443"))
            .is_ok_and(|meta| meta.file_type().is_socket())
}
#[cfg(not(unix))]
fn fixture_options(_: &PgPool) -> bool {
    false
}

/// The test writer validates its synthetic role and Unix-only isolated
/// cluster. A production pool cannot satisfy this fixture admission.
pub struct FixtureWriter {
    pool: PgPool,
}
impl FixtureWriter {
    pub async fn admit(pool: PgPool) -> Result<Self, Error> {
        if !fixture_options(&pool) {
            return Err(Error::Scope);
        }
        let allowed: bool = sqlx::query_scalar(FIXTURE_SCOPE)
            .fetch_one(&pool)
            .await
            .map_err(|_| Error::Scope)?;
        if !allowed {
            return Err(Error::Scope);
        }
        Ok(Self { pool })
    }
    pub async fn apply(&self, account_id: i64, mutation: Mutation) -> Result<Outcome, Error> {
        apply_qualified(&self.pool, account_id, mutation).await
    }
}
/// An explicitly configured, separately qualified writer. No raw pool escapes.
pub struct SmartDnsWriter {
    pool: PgPool,
}
impl SmartDnsWriter {
    pub async fn admit(pool: PgPool) -> std::io::Result<Self> {
        crate::account_lifecycle_role::qualify(
            &pool,
            crate::account_lifecycle_role::OwnerKind::SmartDns,
        )
        .await?;
        Ok(Self { pool })
    }
    pub async fn apply(&self, account_id: i64, mutation: Mutation) -> Result<Outcome, Error> {
        apply_qualified(&self.pool, account_id, mutation).await
    }
}
async fn apply_qualified(
    pool: &PgPool,
    account_id: i64,
    mutation: Mutation,
) -> Result<Outcome, Error> {
    let values: (bool, bool) = match mutation {
        Mutation::Generate(entropy) => {
            sqlx::query_as(GENERATE)
                .bind(account_id)
                .bind(client_id(&entropy))
                .fetch_one(pool)
                .await
        }
        Mutation::Toggle(enabled) => {
            sqlx::query_as(TOGGLE)
                .bind(account_id)
                .bind(enabled)
                .fetch_one(pool)
                .await
        }
    }
    .map_err(|_| Error::Unavailable)?;
    Ok(outcome(values.0, values.1))
}

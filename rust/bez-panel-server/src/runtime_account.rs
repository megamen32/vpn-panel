//! Explicit native staging only. Existing configured logins, database trust,
//! and panel publication remain separate from this candidate mount.

use crate::{
    account_composed_source::{
        ApprovedAccountSettings, InstallRequestInputs, SqlxAccountPageSource,
    },
    account_install::ApprovedInstallerBase,
    account_pages_http::{mount_account_links, mount_account_pages, mount_admin_account_links},
    account_slot_scope::SqlxAccountSlotScope,
    installer_download_http::public_installer_downloads,
    installer_publication::ApprovedInstallerDirectory,
    service_catalog_plan_http::read_startup_manifest,
    session_sqlx::SqlxSessionStore,
    subscription_sqlx::ExistingEndpointRanking,
    subscription_sqlx_http::ranking::{
        snapshots::SqlxRankingEvidence, AccountEndpointRanking, AssignedEndpoint,
    },
    subscription_token::EndpointScope,
};
use axum::Router;
use serde_json::Value;
use sqlx::{postgres::PgRow, PgPool};
use std::{cmp::Ordering, collections::HashSet, io, os::unix::fs::MetadataExt, path::Path};

const INVALID: &str = "invalid account settings manifest";
const READER: &str = "native account requires a scoped account read database role";

pub struct Manifest {
    pub read_pg_env: String,
    directory: ApprovedInstallerDirectory,
    settings: ApprovedAccountSettings<fn(&str, &str) -> Ordering>,
}

impl Manifest {
    pub fn detail_settings(&self) -> ApprovedAccountSettings<fn(&str, &str) -> Ordering> { self.settings.clone() }
}
fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, INVALID)
}

pub(crate) fn qualified_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn configured_text(value: &Value) -> Option<&str> {
    value
        .as_str()
        .filter(|s| !s.is_empty() && !s.bytes().any(|b| b.is_ascii_control()))
}

fn basename(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

pub fn load_manifest(path: &Path, base: &str) -> io::Result<Manifest> {
    if !path.is_absolute() || !base.starts_with("https://") || base.ends_with('/') {
        return Err(invalid());
    }
    ApprovedInstallerBase::parse(base).ok_or_else(invalid)?;
    let value = read_startup_manifest(path).map_err(|_| invalid())?;
    if value.as_object().map(|o| o.len()) != Some(6)
        || value["schemaVersion"].as_u64() != Some(1)
        || value["locale"] != "node-ascii-v1"
    {
        return Err(invalid());
    }
    let read_pg_env = configured_text(&value["readPgEnv"])
        .filter(|s| s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
        .ok_or_else(invalid)?
        .to_owned();
    let order = value["builtInOrder"].as_array().ok_or_else(invalid)?;
    let mut ids = HashSet::new();
    let built_in_order = order
        .iter()
        .map(|v| {
            let id = v
                .as_str()
                .filter(|id| qualified_id(id))
                .ok_or_else(invalid)?;
            ids.insert(id).then(|| id.to_owned()).ok_or_else(invalid)
        })
        .collect::<io::Result<Vec<_>>>()?;
    let defaults = value["defaults"]
        .as_object()
        .filter(|o| o.len() == 4)
        .ok_or_else(invalid)?;
    let text = |key| {
        defaults
            .get(key)
            .and_then(configured_text)
            .map(str::to_owned)
            .ok_or_else(invalid)
    };
    let default_fragment = match defaults.get("fragment").ok_or_else(invalid)? {
        Value::Null => None,
        value => Some(configured_text(value).ok_or_else(invalid)?.to_owned()),
    };
    let default_flow = text("flow")?;
    let default_sni = text("sni")?;
    let default_fingerprint = text("fingerprint")?;
    let artifacts = value["artifacts"]
        .as_object()
        .filter(|o| o.len() == 2)
        .ok_or_else(invalid)?;
    let directory = artifacts
        .get("directory")
        .and_then(Value::as_str)
        .filter(|name| basename(name))
        .ok_or_else(invalid)?;
    let version = artifacts
        .get("version")
        .and_then(configured_text)
        .ok_or_else(invalid)?;
    let parent = path.parent().ok_or_else(invalid)?;
    let root = parent.join(directory);
    let root_metadata = root.symlink_metadata().map_err(|_| invalid())?;
    if !root_metadata.is_dir()
        || root_metadata.mode() & 0o022 != 0
        || root_metadata.uid() != parent.symlink_metadata().map_err(|_| invalid())?.uid()
    {
        return Err(invalid());
    }
    let directory = ApprovedInstallerDirectory::new(&root, version).ok_or_else(invalid)?;
    let publication = directory.read();
    Ok(Manifest {
        read_pg_env,
        directory,
        settings: ApprovedAccountSettings {
            base_url: base.to_owned(),
            built_in_order,
            default_flow,
            default_sni,
            default_fingerprint,
            default_fragment,
            locale_cmp: str::cmp,
            publication,
        },
    })
}

// Limit this optional mount to the same qualified ASCII corpus across
// ranking and slot append; never guess a fallback for other locale inputs.
struct QualifiedRanking<R>(R);
impl<R: ExistingEndpointRanking<Endpoint = AssignedEndpoint>> ExistingEndpointRanking
    for QualifiedRanking<R>
{
    type Endpoint = AssignedEndpoint;
    fn decode_assignment(&self, row: PgRow) -> Result<Self::Endpoint, sqlx::Error> {
        let endpoint = self.0.decode_assignment(row)?;
        qualified_id(&endpoint.id)
            .then_some(endpoint)
            .ok_or_else(|| sqlx::Error::Protocol("unqualified account endpoint ID".into()))
    }
    async fn rank_scoped(
        &self,
        pool: &PgPool,
        rows: Vec<Self::Endpoint>,
        scope: EndpointScope,
    ) -> Result<Vec<Self::Endpoint>, sqlx::Error> {
        self.0.rank_scoped(pool, rows, scope).await
    }
}

const SCOPED_ROLE: &str = r#"
select exists(
  select 1 from pg_catalog.pg_roles where rolname=current_user
   and not rolsuper and not rolcreaterole and not rolbypassrls and not rolreplication
)
and not has_column_privilege('accounts','password_hash','SELECT')
and not exists (
  select 1 from unnest(array['accounts','sessions','vpn_clients','subscription_tokens',
      'smart_dns_clients','client_profiles','endpoints','endpoint_health','vpn_test_events']) as tbl(name)
   where not has_any_column_privilege(tbl.name,'SELECT')
      or has_any_column_privilege(tbl.name,'INSERT,UPDATE')
      or has_table_privilege(tbl.name,'DELETE,TRUNCATE')
)
"#;

pub async fn mount_explicit(
    app: Router,
    read_pool: PgPool,
    manifest: Manifest,
) -> io::Result<Router> {
    let scoped = sqlx::query_scalar::<_, bool>(SCOPED_ROLE)
        .fetch_one(&read_pool)
        .await
        .unwrap_or(false);
    if !scoped {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, READER));
    }
    let ranking =
        AccountEndpointRanking::scoped_provider(SqlxRankingEvidence::default(), str::cmp).0;
    let source = SqlxAccountPageSource::new(
        read_pool.clone(),
        SqlxAccountSlotScope(QualifiedRanking(ranking)),
        manifest.settings,
        InstallRequestInputs::from_system,
    )
    .map_err(|_| invalid())?;
    let sessions = SqlxSessionStore::from_pool(read_pool);
    let account = mount_account_pages(
        app.merge(public_installer_downloads(manifest.directory)),
        sessions.clone(),
        source.clone(),
    );
    let account=mount_account_links(account,sessions.clone(),source.clone());
    Ok(mount_admin_account_links(account,sessions,source))
}

//! Explicit private Unix PG fixture cluster identity. No production owner admission.
use sqlx::PgPool;
use std::{
    fs, io,
    io::Read,
    os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt},
    path::Path,
};
#[derive(Clone, Copy)]
pub(crate) enum FixtureOwnerKind {
    Delete,
    Health,
}
impl FixtureOwnerKind {
    fn spec(self) -> (&'static str, &'static str, &'static str) {
        match self {
            Self::Delete => (
                "fixture_delete",
                ".bezvpn-account-delete-fixture",
                "bezvpn-delete-fixture-",
            ),
            Self::Health => (
                "fixture_health",
                ".bezvpn-endpoint-health-fixture",
                "bezvpn-health-fixture-",
            ),
        }
    }
}
fn invalid() -> io::Error {
    io::Error::other("account delete requires isolated disposable fixture owner")
}
fn marker(pool: &PgPool, kind: FixtureOwnerKind) -> io::Result<String> {
    let (role, marker, prefix) = kind.spec();
    let opts = pool.connect_options();
    let socket = opts.get_socket().ok_or_else(invalid)?;
    let root = socket.parent().ok_or_else(invalid)?;
    let name = root
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(invalid)?;
    if root.parent() != Some(Path::new("/var/tmp"))
        || !name.starts_with("bez-catalog-http-")
        || socket.file_name().and_then(|n| n.to_str()) != Some("socket")
        || opts.get_database() != Some("postgres")
        || opts.get_username() != role
        || root.canonicalize().ok().as_deref() != Some(root)
        || socket.canonicalize().ok().as_deref() != Some(socket)
    {
        return Err(invalid());
    }
    let uid = unsafe { libc::geteuid() };
    for dir in [root, socket] {
        let m = fs::symlink_metadata(dir).map_err(|_| invalid())?;
        if !m.is_dir() || m.uid() != uid || m.mode() & 0o077 != 0 {
            return Err(invalid());
        }
    }
    let sock = socket.join(format!(".s.PGSQL.{}", opts.get_port()));
    let m = fs::symlink_metadata(sock).map_err(|_| invalid())?;
    if !m.file_type().is_socket() || m.uid() != uid {
        return Err(invalid());
    }
    let f = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(root.join(marker))
        .map_err(|_| invalid())?;
    let m = f.metadata().map_err(|_| invalid())?;
    if !m.is_file() || m.uid() != uid || m.mode() & 0o077 != 0 || m.nlink() != 1 || m.len() > 64 {
        return Err(invalid());
    }
    let mut nonce = String::new();
    f.take(65)
        .read_to_string(&mut nonce)
        .map_err(|_| invalid())?;
    if nonce.len() != 32
        || !nonce
            .bytes()
            .all(|c| c.is_ascii_digit() || matches!(c, b'a'..=b'f'))
    {
        return Err(invalid());
    }
    Ok(format!("{prefix}{nonce}"))
}

pub(crate) async fn admit_disposable_cluster(
    pool: &PgPool,
    kind: FixtureOwnerKind,
) -> io::Result<()> {
    let expected = marker(pool, kind)?;
    let (role, _, _) = kind.spec();
    let admitted:bool=sqlx::query_scalar("select current_user::text=$1 and current_database()='postgres' and current_setting('cluster_name')=$2 and current_setting('listen_addresses')='' and inet_server_addr() is null and inet_client_addr() is null")
  .bind(role).bind(expected).fetch_one(pool).await.map_err(|_|invalid())?;
    if admitted {
        Ok(())
    } else {
        Err(invalid())
    }
}

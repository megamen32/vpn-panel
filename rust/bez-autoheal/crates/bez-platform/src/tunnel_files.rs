//! Where the client and the administrator's part of the full VPN meet on
//! Windows.
use crate::adapters::windows_service::program_files;
use std::path::PathBuf;

type Result<T> = std::result::Result<T, String>;

pub const SERVICE: &str = "BezVPNTunnel";
/// Works only while it replaces the administrator's part with a signed version.
pub const UPDATER: &str = "BezVPNUpdate";

/// Only an administrator writes here.
pub fn programs() -> Result<PathBuf> {
    Ok(program_files()?.join("BezVPN"))
}
/// The service writes here, the user reads.
pub fn state() -> Result<PathBuf> {
    Ok(programs()?.join("state"))
}
/// The user writes here, the service reads.
pub fn wish() -> Result<PathBuf> {
    Ok(programs()?.join("wish").join("tunnel.json"))
}
/// The user lays a new version here before the updater starts.
pub fn renewal() -> Result<PathBuf> {
    Ok(programs()?.join("wish").join("update"))
}
/// Why the last update failed, empty after a good one.
pub fn renewal_result() -> Result<PathBuf> {
    Ok(state()?.join("update-error.txt"))
}

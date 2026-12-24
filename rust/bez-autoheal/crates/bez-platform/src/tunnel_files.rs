//! Where the client and the administrator's part of the full VPN meet on
//! Windows.
use crate::adapters::windows_service::program_files;
use std::path::PathBuf;

type Result<T> = std::result::Result<T, String>;

pub const SERVICE: &str = "BezVPNTunnel";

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

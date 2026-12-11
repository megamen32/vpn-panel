//! Load the same private infrastructure file as the TypeScript service.
//! Errors never include configuration bytes, credentials, or filesystem paths.

use crate::model::infrastructure::{InfrastructureConfig, InfrastructureError};
use std::fmt;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

const MAX_CONFIG_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Debug)]
pub enum InfrastructureLoadError {
    Read,
    Permissions,
    TooLarge,
    Configuration(InfrastructureError),
}

impl fmt::Display for InfrastructureLoadError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read => formatter.write_str("cannot read infrastructure configuration"),
            Self::Permissions => formatter
                .write_str("infrastructure configuration must be an owner-only regular file"),
            Self::TooLarge => {
                formatter.write_str("infrastructure configuration exceeds the size limit")
            }
            Self::Configuration(error) => fmt::Display::fmt(error, formatter),
        }
    }
}

impl std::error::Error for InfrastructureLoadError {}

fn read_private(path: &Path) -> Result<InfrastructureConfig, InfrastructureLoadError> {
    let file = File::open(path).map_err(|_| InfrastructureLoadError::Read)?;
    let metadata = file.metadata().map_err(|_| InfrastructureLoadError::Read)?;
    if !metadata.is_file() {
        return Err(InfrastructureLoadError::Permissions);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(InfrastructureLoadError::Permissions);
        }
    }
    let mut bytes = Vec::new();
    file.take(MAX_CONFIG_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| InfrastructureLoadError::Read)?;
    if bytes.len() as u64 > MAX_CONFIG_BYTES {
        return Err(InfrastructureLoadError::TooLarge);
    }
    InfrastructureConfig::from_json(&bytes).map_err(InfrastructureLoadError::Configuration)
}

/// Explicit paths are authoritative. A broken explicit file never falls back.
pub fn load_from_paths(
    explicit: Option<&Path>,
    private: &Path,
) -> Result<InfrastructureConfig, InfrastructureLoadError> {
    if let Some(path) = explicit {
        return read_private(path);
    }
    match private.try_exists() {
        Ok(true) => read_private(private),
        Ok(false) => {
            InfrastructureConfig::example().map_err(InfrastructureLoadError::Configuration)
        }
        Err(_) => Err(InfrastructureLoadError::Read),
    }
}

fn default_private_path() -> Result<PathBuf, InfrastructureLoadError> {
    let current = std::env::current_dir().map_err(|_| InfrastructureLoadError::Read)?;
    for directory in current.ancestors() {
        if directory
            .join("config/infrastructure.example.json")
            .is_file()
            && directory.join("package.json").is_file()
        {
            return Ok(directory.join("private/infrastructure.json"));
        }
    }
    Ok(PathBuf::from("/etc/vpn-panel/infrastructure.json"))
}

pub fn load_infrastructure() -> Result<InfrastructureConfig, InfrastructureLoadError> {
    if let Some(path) = std::env::var_os("VPN_PANEL_INFRA_CONFIG") {
        return read_private(Path::new(&path));
    }
    load_from_paths(None, &default_private_path()?)
}

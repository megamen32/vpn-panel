//! Explicit non-secret settings input for a staged diagnostic subscription.
use super::sing_box_producer::ApprovedSingBoxSettings;
use serde_json::Value;
use std::{
    fs::OpenOptions,
    io::{self, Read},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};

const MAX_SETTINGS: u64 = 32 * 1024;

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "invalid sing-box settings")
}

fn parse_settings(value: &Value, base: &str) -> io::Result<ApprovedSingBoxSettings> {
    const FIELDS: &[&str] = &[
        "sni",
        "fingerprint",
        "flow",
        "publicBaseUrl",
        "catalogUserFacing",
    ];
    let object = value.as_object().ok_or_else(invalid)?;
    if object.len() != FIELDS.len() || object.keys().any(|key| !FIELDS.contains(&key.as_str())) {
        return Err(invalid());
    }
    let text = |value: &Value| {
        value
            .as_str()
            .filter(|value| !value.trim().is_empty() && !value.chars().any(char::is_control))
            .map(str::to_owned)
            .ok_or_else(invalid)
    };
    let public_base_url = text(&value["publicBaseUrl"])?;
    if public_base_url != base {
        return Err(invalid());
    }
    let catalog_user_facing = value["catalogUserFacing"]
        .as_array()
        .ok_or_else(invalid)?
        .iter()
        .map(text)
        .collect::<io::Result<_>>()?;
    Ok(ApprovedSingBoxSettings {
        sni: text(&value["sni"])?,
        fingerprint: text(&value["fingerprint"])?,
        flow: text(&value["flow"])?,
        public_base_url,
        catalog_user_facing,
    })
}

/// No ambient settings or credential file access. Even though this projection
/// is non-secret, do not follow symlinks or accept another user's file.
pub fn load_settings(path: &Path, base: &str) -> io::Result<ApprovedSingBoxSettings> {
    if !path.is_absolute() {
        return Err(invalid());
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| invalid())?;
    let meta = file.metadata().map_err(|_| invalid())?;
    // SAFETY: geteuid has no arguments.
    if !meta.is_file() || meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o077 != 0 {
        return Err(invalid());
    }
    let mut bytes = Vec::new();
    file.take(MAX_SETTINGS + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| invalid())?;
    if bytes.len() as u64 > MAX_SETTINGS {
        return Err(invalid());
    }
    let value = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
    parse_settings(&value, base)
}

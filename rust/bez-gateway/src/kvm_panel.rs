//! Source-only opt-in static panel for Sipeed NanoKVM v1.4.3.
//! No second server or authentication, no executable uploaded user input.
use crate::device::{lan, Failure, Home};
use crate::serve;
use serde::Serialize;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::Ipv4Addr;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

const HOME: &str = "/opt/bezvpn";
const WEB: &str = "/kvmapp/server/web";
const SCRIPTS: &str = "/etc/kvm/scripts";
const STATUS: &str = "bezvpn-status.sh";
const ENABLED: &str = "kvm-panel-enabled";
const MARKER: &[u8] = b"v1\n";
const STATUS_SCRIPT: &[u8] = b"#!/bin/sh\nexec /opt/bezvpn/bez-gateway kvm-status\n";
const ASSETS: &[(&str, &[u8])] = &[
    ("index.html", include_bytes!("kvm-panel/index.html")),
    ("style.css", include_bytes!("kvm-panel/style.css")),
    ("page.js", include_bytes!("kvm-panel/page.js")),
];

#[derive(Serialize)]
struct Report {
    working: bool,
    address: Option<Ipv4Addr>,
    countries: Vec<String>,
    telegram: Option<TelegramEndpoint>,
}

/// Only a separately verified LAN-restricted SOCKS readback may populate this field.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct TelegramEndpoint {
    address: Ipv4Addr,
    port: std::num::NonZeroU16,
    lan_only: bool,
}

fn report(address: Option<Ipv4Addr>, healthy: bool) -> Report {
    let address = address.filter(Ipv4Addr::is_private);
    // The existing probe establishes DNS and HTTPS. It does not establish a
    // specific egress country or that an independently guarded SOCKS port
    // is active, so do not infer either from configured tags/addresses.
    Report {
        working: healthy && address.is_some(),
        address,
        countries: Vec::new(),
        telegram: None,
    }
}

pub fn status(home: &Home) -> Result<(), Failure> {
    let before = lan();
    let healthy = before.is_some() && serve::health(home).is_ok();
    let after = lan();
    let value = report(after, healthy && before == after);
    // Never return the gateway probe's diagnostic text, configuration, tags,
    // subscription, or raw external process output through Sipeed.
    println!(
        "{}",
        serde_json::to_string(&value).map_err(|_| "status encoding failed")?
    );
    Ok(())
}

fn secure_dir(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .is_ok_and(|meta| meta.is_dir() && meta.uid() == 0 && meta.mode() & 0o022 == 0)
}

fn mkdir(path: &Path) -> Result<(), Failure> {
    if !path.exists() {
        fs::create_dir(path).map_err(|_| "panel directory unavailable")?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755))
            .map_err(|_| "panel directory mode unavailable")?;
    }
    secure_dir(path)
        .then_some(())
        .ok_or("unsafe panel directory".into())
}

fn existing(path: &Path, max: usize) -> Result<Option<Vec<u8>>, Failure> {
    let mut file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err("unavailable panel file".into()),
    };
    let meta = file.metadata().map_err(|_| "unavailable panel metadata")?;
    if !meta.is_file()
        || meta.uid() != 0
        || meta.nlink() != 1
        || meta.mode() & 0o022 != 0
        || meta.len() > max as u64
    {
        return Err("unsafe panel file".into());
    }
    let mut bytes = Vec::new();
    Read::by_ref(&mut file)
        .take(max as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "unavailable panel file")?;
    if bytes.len() > max {
        return Err("unsafe panel file".into());
    }
    Ok(Some(bytes))
}

fn put(path: &Path, content: &[u8], mode: u32, replacing: bool) -> Result<(), Failure> {
    let previous = existing(path, 64 * 1024)?;
    if previous.as_deref() == Some(content) {
        let meta = fs::symlink_metadata(path).map_err(|_| "unavailable panel metadata")?;
        if meta.mode() & 0o777 == mode {
            return Ok(());
        }
        // Replace rather than mutating an existing file in place.
    } else if previous.is_some() && !replacing {
        return Err("conflicting panel file".into());
    }
    let stage = path.with_extension(format!("bezvpn-{}.new", std::process::id()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&stage)
        .map_err(|_| "panel staging failed")?;
    let result = file
        .write_all(content)
        .and_then(|_| file.set_permissions(fs::Permissions::from_mode(mode)))
        .and_then(|_| file.sync_all())
        .and_then(|_| fs::rename(&stage, path));
    if result.is_err() {
        let _ = fs::remove_file(stage);
    }
    result.map_err(|_| "panel install failed".into())
}

fn enabled(home: &Home) -> bool {
    home.0 == Path::new(HOME)
        && secure_dir(&home.0)
        && existing(&home.file(ENABLED), MARKER.len())
            .is_ok_and(|value| value.as_deref() == Some(MARKER))
}

fn restore(home: &Home, replacing: bool) -> Result<(), Failure> {
    let web = Path::new(WEB);
    let scripts = Path::new(SCRIPTS);
    if home.0 != Path::new(HOME)
        || !secure_dir(&home.0)
        || !secure_dir(web)
        || !secure_dir(Path::new("/etc/kvm"))
    {
        return Err("requires stock root-owned NanoKVM directories".into());
    }
    let page = web.join("bezvpn");
    mkdir(&page)?;
    mkdir(scripts)?;
    // Validate all existing targets before writing any replacement.
    for (name, bytes) in ASSETS {
        let old = existing(&page.join(name), 64 * 1024)?;
        if !replacing && old.as_deref().is_some_and(|old| old != *bytes) {
            return Err("conflicting panel file".into());
        }
    }
    let old = existing(&scripts.join(STATUS), 64 * 1024)?;
    if !replacing && old.as_deref().is_some_and(|old| old != STATUS_SCRIPT) {
        return Err("conflicting script file".into());
    }
    for (name, bytes) in ASSETS {
        put(&page.join(name), bytes, 0o644, replacing)?;
    }
    put(&scripts.join(STATUS), STATUS_SCRIPT, 0o700, replacing)
}

/// An explicit install, never automatic enrollment. The keeper restores
/// its owned static files after a vendor update only after this marker.
pub fn install(home: &Home) -> Result<(), Failure> {
    let was_enabled = enabled(home);
    restore(home, was_enabled)?;
    put(&home.file(ENABLED), MARKER, 0o600, false)
}

pub fn maintain(home: &Home) {
    if enabled(home) && restore(home, true).is_err() {
        eprintln!("bez-gateway: NanoKVM panel restore unavailable");
    }
}

pub fn preserve_enablement(home: &Home, fresh: &Home) -> Result<(), Failure> {
    if enabled(home) {
        put(&fresh.file(ENABLED), MARKER, 0o600, false)?;
    }
    Ok(())
}

pub fn remove(home: &Home) {
    if !enabled(home) {
        return;
    }
    // Remove only precise, previously installed content, not any other
    // vendor or operator file (including the independent branding overlay).
    let page = Path::new(WEB).join("bezvpn");
    let scripts = Path::new(SCRIPTS);
    if secure_dir(&page) {
        for (name, bytes) in ASSETS {
            let path = page.join(name);
            if existing(&path, bytes.len()).is_ok_and(|old| old.as_deref() == Some(*bytes)) {
                let _ = fs::remove_file(path);
            }
        }
    }
    if secure_dir(scripts) {
        let path = scripts.join(STATUS);
        if existing(&path, STATUS_SCRIPT.len())
            .is_ok_and(|old| old.as_deref() == Some(STATUS_SCRIPT))
        {
            let _ = fs::remove_file(path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn report_only_contains_typed_status_never_unproven_routes() {
        let address = Some(Ipv4Addr::new(192, 168, 10, 2));
        let body = serde_json::to_value(report(address, true)).unwrap();
        assert_eq!(
            body,
            serde_json::json!({"working":true,"address":"192.168.10.2","countries":[],"telegram":null})
        );
        assert_eq!(
            serde_json::to_value(report(Some(Ipv4Addr::new(8, 8, 8, 8)), true)).unwrap(),
            serde_json::json!({"working":false,"address":null,"countries":[],"telegram":null})
        );
        assert!(!report(address, false).working);
        assert!(!report(None, true).working);
    }
}

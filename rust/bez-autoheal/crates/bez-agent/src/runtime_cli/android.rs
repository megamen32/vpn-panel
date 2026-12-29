//! Android: the application starts and stops the page, and the system replaces
//! all programs together. There are no services of our own to keep.
use super::*;

pub(super) const WITH_TRAY: bool = false;
pub(super) use super::plain_services::{capture, reload, restore};
#[allow(dead_code)]
pub(super) const LAUNCHER: &str = "bezvpn";

const BY_THE_SYSTEM: &str = "На Android программой управляет само приложение";

/// What a new installation starts with.
const FIRST_SETTINGS: [(&str, &str); 5] = [
    ("auto-update", "enabled=0\n"),
    ("state", "mode=smart\n"),
    ("endpoint", "auto-balanced\n"),
    ("proxy-mode", "mode=http\n"),
    // Other VPN applications like 10808 and 10809.
    ("ports", "socks=28108\nhttp=28109\n"),
];
/// Where Android keeps the authorities it trusts, the newer place first.
const AUTHORITIES: [&str; 2] = [
    "/apex/com.android.conscrypt/cacerts",
    "/system/etc/security/cacerts",
];
const CERTIFICATE: (&str, &str) = ("-----BEGIN CERTIFICATE-----", "-----END CERTIFICATE-----");

/// The certificate alone, without the words about it.
fn certificate(file: &str) -> Option<&str> {
    let begin = file.find(CERTIFICATE.0)?;
    let end = file[begin..].find(CERTIFICATE.1)? + begin + CERTIFICATE.1.len();
    Some(&file[begin..end])
}
/// curl wants one file where Android has a folder.
fn authorities() -> String {
    AUTHORITIES
        .iter()
        .filter_map(|folder| fs::read_dir(folder).ok())
        .map(|files| {
            files
                .flatten()
                .filter_map(|file| fs::read_to_string(file.path()).ok())
                .filter_map(|file| certificate(&file).map(str::to_owned))
                .collect::<Vec<_>>()
                .join("\n")
        })
        .find(|all| !all.is_empty())
        .unwrap_or_default()
}
/// Before every start: the settings a new installation needs and the way to
/// the programs, whose folder changes with every version.
pub(crate) fn prepare() -> Result<()> {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let root = native_cli::state_dir()?;
    let bin = root.join("bin");
    fs::create_dir_all(&bin)?;
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700))?;
    for (name, text) in FIRST_SETTINGS {
        if root.join(name).symlink_metadata().is_err() {
            write_private(&root.join(name), text.as_bytes())?;
        }
    }
    let engine = bin.join("xray");
    if engine.symlink_metadata().is_ok() {
        fs::remove_file(&engine)?;
    }
    symlink(native_cli::android_program("xray")?, &engine)?;
    let trusted = root.join("authorities.pem");
    write_private(&trusted, authorities().as_bytes())?;
    std::env::set_var("CURL_CA_BUNDLE", trusted);
    // Our own programs inherit it, and nobody else can read it.
    if std::env::var_os(bez_probes::PASSWORD).is_none() {
        std::env::set_var(bez_probes::PASSWORD, password()?);
    }
    Ok(())
}
/// A new password of the engine's proxies for every start of the client.
fn password() -> Result<String> {
    let mut bytes = [0u8; 24];
    fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

/// What still has a meaning here.
pub(super) fn knows(args: &[String]) -> bool {
    matches!(
        args.iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .as_slice(),
        ["runtime", "identity", ..] | ["auto-update"] | ["auto-update", "status"]
    )
}
pub(super) fn loaded(_label: &str) -> Result<bool> {
    Ok(false)
}
pub(super) fn stop_service(_label: &str) -> Result<()> {
    Ok(())
}
pub(super) fn ensure_service(_label: &str, _enable: bool) -> Result<()> {
    Err(BY_THE_SYSTEM.into())
}
pub(super) fn kick_update() -> Result<()> {
    Err(BY_THE_SYSTEM.into())
}
pub(super) fn authorize_components() -> Result<String> {
    Err(BY_THE_SYSTEM.into())
}
pub(super) fn opened_as_application(_args: &[String]) -> bool {
    false
}
pub(super) fn open_dashboard(_place: &str) -> Result<()> {
    Ok(())
}
#[allow(dead_code)]
pub(super) fn after_first_start() -> Result<String> {
    Ok(String::new())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_certificate_is_taken_from_a_file() {
        let file = "-----BEGIN CERTIFICATE-----\nAA\n-----END CERTIFICATE-----\nIssuer: C=XX\n";
        assert_eq!(
            certificate(file),
            Some("-----BEGIN CERTIFICATE-----\nAA\n-----END CERTIFICATE-----")
        );
        assert_eq!(certificate("Issuer: C=XX"), None);
    }
}

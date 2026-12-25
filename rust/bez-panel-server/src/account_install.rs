//! Prepare the ordinary copyable account commands for the existing installer
//! routes. The caller owns authorization, approved package metadata, UTC
//! time, and independent nonce bytes from an OS RNG.

use crate::{
    install_grant::{issue, Platform, TTL_SECONDS},
    presentation::PreparedAccountInstall,
    presentation_install::InstallBaseUrl,
};
use url::Url;

/// Site configuration only, not the Host header or a request parameter.
/// Keep raw and normalized forms: Node used the raw admitted base on Windows,
/// and WHATWG-normalized HTTPS host/path on macOS.
pub struct ApprovedInstallerBase<'a> {
    raw: &'a str,
    parsed: Url,
}

impl<'a> ApprovedInstallerBase<'a> {
    pub fn parse(raw: &'a str) -> Option<Self> {
        InstallBaseUrl::parse(raw).ok()?;
        let parsed = Url::parse(raw).ok()?;
        if parsed.scheme() != "https"
            || parsed.host().is_none()
            || !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.query().is_some()
            || parsed.fragment().is_some()
            || parsed.path().starts_with("//")
        {
            return None;
        }
        Some(Self { raw, parsed })
    }
}

/// Exact independently approved publication state. No inferred defaults.
#[derive(Clone, Copy)]
pub struct InstallerPublication {
    pub macos_arm64: bool,
    pub macos_x64: bool,
    pub windows_x64: bool,
    pub windows_arm64: bool,
}

/// May contain usable installer grants; deliberately no Debug or Display.
pub struct AccountInstall {
    publication: InstallerPublication,
    macos: String,
    windows: String,
}

impl AccountInstall {
    pub fn view(&self) -> PreparedAccountInstall<'_> {
        let publication = self.publication;
        PreparedAccountInstall {
            macos_arm64: publication.macos_arm64,
            macos_x64: publication.macos_x64,
            windows_x64: publication.windows_x64,
            windows_arm64: publication.windows_arm64,
            macos_command: &self.macos,
            windows_command: &self.windows,
        }
    }
}

pub fn prepare_install(
    base: ApprovedInstallerBase<'_>,
    publication: InstallerPublication,
    account_id: &str,
    key: &str,
    now: u64,
    macos_nonce: [u8; 16],
    windows_nonce: [u8; 16],
) -> Option<AccountInstall> {
    let macos = issue(
        Platform::Macos,
        account_id,
        key,
        now,
        TTL_SECONDS,
        macos_nonce,
    )?;
    let windows = issue(
        Platform::Windows,
        account_id,
        key,
        now,
        TTL_SECONDS,
        windows_nonce,
    )?;
    let prefix = base.parsed.path().trim_end_matches('/');
    let normalized = base.parsed.join(&format!("{prefix}/install/bez")).ok()?;
    let shell_url = normalized.as_str().replace('\'', "'\\''");
    let raw_base = base.raw.trim_end_matches('/');
    Some(AccountInstall {
        publication,
        macos: format!("(set -o pipefail && curl -q -fsSL --proto '=https' -H 'Authorization: Bearer {macos}' '{shell_url}' | /bin/bash -s -- bootstrap-install)"),
        windows: format!("iwr -useb -Headers @{{Authorization='Bearer {windows}'}} '{raw_base}/install/bez-windows' | iex"),
    })
}

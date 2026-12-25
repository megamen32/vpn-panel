//! Neutral public landing presentation for the isolated Rust panel.
//!
//! The HTML is a byte-for-byte transition snapshot of the existing renderer,
//! verified by tests/check-landing-parity.mjs. The legacy and Rust routes are
//! not switched together yet. At cutover, make this asset the shared markup
//! source instead of retaining two independently edited copies.

#[path = "presentation_account.rs"]
mod account;
#[path = "presentation_account_complete.rs"]
mod account_complete;

pub use account_complete::{
    authorized_account_html, AccountPreparedInputError, AccountQrReference, AccountSubscription,
    AuthorizedAccountView, PreparedAccountInstall,
};

pub use crate::presentation_login::{login_page, LoginKind};
pub use account::{
    account_page_sections, account_page_sections_with_dns, account_unavailable_endpoints,
    AccountCopyLink, AccountCopyLinkError, AccountDnsInputError, AccountDnsLabel,
    AccountDnsProfileLink, AccountDnsView, AccountPageSections, AccountPageView,
    AccountPageWithDnsSections, AccountSlotView, UnavailableEndpoint,
};
pub use account_complete::phone_links;

/// Render the presentation-only /account heading from display data already
/// obtained by the authenticated caller. Never reads a session or secrets.
pub fn account_header(display_name: &str, slot_availability: &[bool]) -> String {
    account::account_header(display_name, slot_availability)
}

/// Render the shared shell around a static, trusted HTML template.
///
/// The title is escaped. The template is included verbatim; this is a
/// presentation-only API, not an HTTP route or an authentication adapter.
pub fn page_with_static_body(title: &str, template: &'static str) -> String {
    crate::presentation_shell::page(title, template)
}

pub use crate::presentation_shell::html_text;

/// An admin page inside the shared menu. The caller escapes everything that
/// people typed; the title is escaped here.
pub fn admin_page(title: &str, path: &str, trusted_body: &str) -> String {
    let layout = crate::presentation_admin::admin_layout(path, trusted_body);
    crate::presentation_shell::page(title, &layout)
}

/// Fixed public content. Neither Host, Origin nor a configured base URL can
/// become HTML input to the landing route.
pub fn landing_page() -> &'static str {
    include_str!("presentation_assets/landing.html")
}

#[cfg(test)]
mod tests {
    use super::landing_page;

    #[test]
    fn landing_keeps_neutral_links_and_shared_qr_support() {
        let html = landing_page();
        assert!(html.starts_with("<!doctype html>"));
        assert!(html.contains("<html lang=\"ru\">"));
        assert!(html.contains("href=\"/install\""));
        assert!(html.contains("href=\"/admin\""));
        assert!(html.contains("function openQr(token)"));
        assert!(!html.contains("${"));
    }
}

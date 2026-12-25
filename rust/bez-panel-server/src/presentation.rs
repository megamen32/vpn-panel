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
#[path = "presentation_admin_tests.rs"]
mod admin_tests;
#[path = "presentation_admin.rs"]
mod admin_tests_chrome;
#[path = "presentation_admin_tests_native.rs"]
mod admin_tests_native;
#[path = "presentation_admin_user.rs"]
mod admin_user;

pub use admin_user::{
    admin_user_readonly_html, AdminUserDeviceCounts, AdminUserEndpoint, AdminUserEndpointScope,
    AdminUserEndpointState, AdminUserHapp, AdminUserReadOnlyView, AdminUserSmartDns,
};

pub use admin_tests_native::{
    admin_tests_readonly_html, AdminTestMatrixDetails, AdminTestPurpose, AdminTestsDashboardView,
    InvalidAdminTestsDashboard,
};

pub use admin_tests::{
    admin_test_endpoint_order, admin_tests_status_html, AdminTestEndpoint, AdminTestHealth,
    AdminTestsView,
};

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

#[path = "presentation_service_catalog.rs"]
mod service_catalog;
pub use service_catalog::service_catalog_editor_html;

#[path = "presentation_smart_dns.rs"]
mod smart_dns;
pub use smart_dns::{smart_dns_draft_section_html, SmartDnsDraft, SmartDnsDraftError};

#[path = "presentation_smart_dns_delivery.rs"]
mod smart_dns_delivery;
pub use smart_dns_delivery::smart_dns_delivery_section_html;

#[path = "presentation_smart_dns_sections.rs"]
mod smart_dns_sections;
pub use smart_dns_sections::{smart_dns_page_sections, SmartDnsPageSections, SmartDnsPageSectionsInput};

#[path = "presentation_smart_dns_geo.rs"]
mod smart_dns_geo;
pub use smart_dns_geo::SmartDnsNotices;

#[path = "presentation_smart_dns_rules.rs"]
mod smart_dns_rules;

#[path = "presentation_smart_dns_edge.rs"]
mod smart_dns_edge;

#[path = "presentation_smart_dns_restricted.rs"]
mod smart_dns_restricted;
pub use smart_dns_restricted::SmartDnsRestricted;

#[path = "presentation_smart_dns_page.rs"]
mod smart_dns_page;
pub use smart_dns_page::{smart_dns_page_html, SmartDnsPageInput, SmartDnsPageInputError};
#[path = "presentation_admin_tests_active.rs"]
mod admin_tests_active;
pub use admin_tests_active::{admin_tests_active_html,admin_tests_active_html_with_speed,AdminTestScore};

// Candidate exact interactive admin-user detail frame.
#[cfg(all(feature = "native-install-grants", feature = "subscription-pg-sqlx"))]
#[path = "presentation_admin_detail_frame.rs"]
pub mod admin_detail_frame;

#[cfg(all(feature = "native-install-grants", feature = "subscription-pg-sqlx"))]
#[path = "presentation_admin_dashboard.rs"]
mod admin_dashboard;
#[cfg(all(feature = "native-install-grants", feature = "subscription-pg-sqlx"))]
pub use admin_dashboard::admin_dashboard_html;

use super::{
    admin_tests_chrome::admin_layout, smart_dns_page_sections, smart_dns_sections::fill,
    SmartDnsPageSectionsInput,
};
use crate::presentation_shell::page;

const BODY: &str = include_str!("presentation_assets/admin-smart-dns-page.html");

/// An already-authorized prepared page snapshot. This does not authenticate
/// a request: the HTTP caller must pass its established role check and fresh
/// state loaders before preparing a view.
pub struct SmartDnsPageInput<'a>(SmartDnsPageSectionsInput<'a>);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SmartDnsPageInputError {
    MissingPolicyRevision,
    MissingRulesEditorRevision,
    MismatchedPolicyRevisions,
}

impl std::fmt::Display for SmartDnsPageInputError {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str(match self {
            Self::MissingPolicyRevision => {
                "Smart DNS page requires an explicit prepared policy revision"
            }
            Self::MissingRulesEditorRevision => "Smart DNS page requires a prepared routing editor",
            Self::MismatchedPolicyRevisions => {
                "Smart DNS quick actions and rules editor must use the same policy revision"
            }
        })
    }
}
impl std::error::Error for SmartDnsPageInputError {}

impl<'a> SmartDnsPageInput<'a> {
    /// Confirm only consistency between the two render inputs, not authority to
    /// perform an action. The existing POST handlers still own verification.
    pub fn from_prepared_sections(
        input: SmartDnsPageSectionsInput<'a>,
    ) -> Result<Self, SmartDnsPageInputError> {
        let revision = input
            .revision
            .filter(|value| !value.is_empty())
            .ok_or(SmartDnsPageInputError::MissingPolicyRevision)?;
        let editor_revision = input
            .rules_editor
            .and_then(|editor| editor["revision"].as_str())
            .filter(|value| !value.is_empty())
            .ok_or(SmartDnsPageInputError::MissingRulesEditorRevision)?;
        if revision != editor_revision {
            return Err(SmartDnsPageInputError::MismatchedPolicyRevisions);
        }
        Ok(Self(input))
    }
}

/// Render the complete Smart DNS admin page with the original fixed chrome and
/// action paths. Every slot comes from the maintained Rust presentation code.
pub fn smart_dns_page_html(
    input: SmartDnsPageInput<'_>,
) -> Result<String, Box<dyn std::error::Error>> {
    let present = [
        input.0.notices.route_error,
        input.0.notices.edge_message,
        input.0.notices.edge_error,
    ]
    .map(|value| value.is_some_and(|value| !value.is_empty()));
    let sections = smart_dns_page_sections(input.0)?;
    let mut notices = sections.notices.iter().map(String::as_str);
    let [route_error, edge_message, edge_error] = present.map(|present| {
        if present {
            notices.next().expect("prepared notice rendered")
        } else {
            ""
        }
    });
    let body = fill(
        BODY,
        &[
            ("@@RESTRICTED@@", &sections.restricted_services),
            ("@@DRAFT@@", &sections.draft),
            ("@@GEO@@", &sections.geo_catalog),
            ("@@ROUTE_ERROR@@", route_error),
            ("@@EDGE_MESSAGE@@", edge_message),
            ("@@EDGE_ERROR@@", edge_error),
            ("@@EDGE@@", &sections.smart_edge),
            ("@@ROUTE_CHECK@@", &sections.route_check),
            ("@@DELIVERY@@", &sections.delivery),
            ("@@RULES@@", &sections.rules_editor),
            ("@@QUICK@@", &sections.quick_route_script),
        ],
    );
    Ok(page("Smart DNS", &admin_layout("/admin/smart-dns", &body)))
}

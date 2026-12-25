use super::service_catalog::service_catalog_editor_parts;
use serde_json::Value;

const DRAFT: &str = include_str!("presentation_assets/smart-dns-service-catalog-draft.html");
const SAVE_ACTION: &str = "/api/admin/service-catalog";

/// Snapshot obtained by an already authorized page caller. No I/O happens at
/// this boundary; obtain a new draft and fresh capabilities for every render.
pub enum SmartDnsDraft<'a> {
    Loaded {
        catalog: &'a Value,
        targets: &'a Value,
    },
    /// A page without the draft subsection, as in the previous renderer.
    Absent,
    /// An actual load failure, not the existing ENOENT-to-legacy fallback.
    Unavailable,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SmartDnsDraftError {
    DraftUnavailable,
    InvalidDraft,
}

impl std::fmt::Display for SmartDnsDraftError {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str(match self {
            Self::DraftUnavailable => "Smart DNS service catalog draft unavailable",
            Self::InvalidDraft => "invalid Smart DNS service catalog draft",
        })
    }
}
impl std::error::Error for SmartDnsDraftError {}

/// Compose the draft subsection in-process. The admin handler retains role
/// admission, draft loading/fallback, and the independently maintained action.
pub fn smart_dns_draft_section_html(
    draft: SmartDnsDraft<'_>,
) -> Result<String, SmartDnsDraftError> {
    let (catalog, targets) = match draft {
        SmartDnsDraft::Loaded { catalog, targets } => (catalog, targets),
        SmartDnsDraft::Absent => return Ok(String::new()),
        SmartDnsDraft::Unavailable => return Err(SmartDnsDraftError::DraftUnavailable),
    };
    if !targets.is_array() {
        return Err(SmartDnsDraftError::InvalidDraft);
    }
    let html = service_catalog_editor_parts(
        catalog,
        targets,
        Some(SAVE_ACTION),
        "service-catalog-editor",
    )
    .map_err(|_| SmartDnsDraftError::InvalidDraft)?;
    let (before, after) = DRAFT
        .split_once("@@SERVICE_CATALOG_EDITOR@@")
        .expect("static draft editor slot");
    Ok([before, &html, after].concat())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn distinguishes_omitted_draft_failed_draft_and_successfully_loaded_empty_draft() {
        assert_eq!(
            smart_dns_draft_section_html(SmartDnsDraft::Absent),
            Ok(String::new())
        );
        assert_eq!(
            smart_dns_draft_section_html(SmartDnsDraft::Unavailable),
            Err(SmartDnsDraftError::DraftUnavailable)
        );
        let html = smart_dns_draft_section_html(SmartDnsDraft::Loaded {
            catalog: &json!({"services": []}),
            targets: &json!([]),
        })
        .unwrap();
        assert!(html.contains("No services configured."));
        assert!(html.contains("not active"));
    }
}

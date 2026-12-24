//! Router desync's read-only unavailable view. The Rust HTTP server must
//! not select it for a reachable router or bypass the existing admin boundary.

use super::presentation_admin::admin_layout;
use super::presentation_shell::{html_text, page};

const UNAVAILABLE: &str = include_str!("presentation_assets/router-desync-unavailable.html");
const ERROR: &str = "__BEZ_DESYNC_ERROR_697E__";

pub fn router_desync_unavailable(error: Option<&str>) -> String {
    let (before, after) = UNAVAILABLE
        .split_once(ERROR)
        .expect("router desync error marker");
    let error = html_text(
        error
            .filter(|value| !value.is_empty())
            .unwrap_or("no response"),
    );
    let body = [before, &error, after].concat();
    page(
        "Router DPI desync",
        &admin_layout("/admin/router/desync", &body),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_defaults_only_for_missing_or_empty_error() {
        let missing = router_desync_unavailable(None);
        assert_eq!(missing, router_desync_unavailable(Some("")));
        assert!(missing.contains(">no response</p>"));
        assert!(!router_desync_unavailable(Some(" ")).contains(">no response</p>"));
        assert!(missing.contains(r#"href="/admin/router/desync" class="sidebar-link active""#));
        assert!(missing.contains(r#"method="get" action="/admin/router/desync""#));
    }

    #[test]
    fn error_is_escaped_without_rescanning_markers() {
        let page = router_desync_unavailable(Some("A < B & \"C\" 'D' > E __BEZ_ADMIN_BODY_697E__"));
        assert!(page
            .contains("A &lt; B &amp; &quot;C&quot; &#39;D&#39; &gt; E __BEZ_ADMIN_BODY_697E__"));
        assert!(!page.contains("A < B"));
    }
}

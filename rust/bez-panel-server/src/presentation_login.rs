//! Presentation only. This file must not admit requests or submit credentials.

use crate::presentation_shell as shell;

const TEMPLATE: &str = include_str!("presentation_assets/login-body.html");
const TITLE: &str = "__BEZ_LOGIN_TITLE_45B4__";
const SUBTITLE: &str = "__BEZ_LOGIN_SUBTITLE_45B4__";
const ACTION: &str = "__BEZ_LOGIN_ACTION_45B4__";
const ERROR: &str = "__BEZ_LOGIN_ERROR_45B4__";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LoginKind {
    Admin,
    User,
}

pub fn login_page(kind: LoginKind, error: Option<&str>) -> String {
    let (title, subtitle, action) = match kind {
        LoginKind::Admin => ("BezVPN Admin", "Administrative access", "/api/admin/login"),
        LoginKind::User => ("BezVPN", "VPN access", "/api/user/login"),
    };
    let body = TEMPLATE
        .replace(TITLE, title)
        .replace(SUBTITLE, subtitle)
        .replace(ACTION, action);
    let error = error.filter(|value| !value.is_empty()).map_or_else(String::new, |value| {
        format!(
            "<div class=\"tag tag-error\" style=\"margin-bottom:16px;justify-content:center\">{}</div>",
            shell::html_text(value),
        )
    });
    shell::page(title, &body.replace(ERROR, &error))
}

#[cfg(test)]
mod tests {
    use super::{login_page, LoginKind};

    #[test]
    fn both_modes_keep_the_existing_form_actions_and_fields() {
        for (kind, path, title) in [
            (LoginKind::Admin, "/api/admin/login", "BezVPN Admin"),
            (LoginKind::User, "/api/user/login", "BezVPN"),
        ] {
            let html = login_page(kind, None);
            assert!(html.contains(&format!("<title>{title}</title>")));
            assert!(html.contains(&format!("<form method=\"post\" action=\"{path}\">")));
            assert!(html.contains("name=\"login\" autocomplete=\"username\""));
            assert!(html.contains("name=\"password\" type=\"password\""));
            assert!(!html.contains("<div class=\"tag tag-error\""));
            assert_eq!(html, login_page(kind, Some("")));
        }
    }

    #[test]
    fn error_text_is_escaped_without_resolving_template_markers() {
        let html = login_page(
            LoginKind::User,
            Some("A < B & \"C\" 'D' > E __BEZ_LOGIN_ACTION_45B4__"),
        );
        assert!(html
            .contains("A &lt; B &amp; &quot;C&quot; &#39;D&#39; &gt; E __BEZ_LOGIN_ACTION_45B4__"));
        assert!(!html.contains("A < B"));
    }
}

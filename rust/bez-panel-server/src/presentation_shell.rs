//! Shared presentational shell copied exactly from the legacy page function.
//! The caller supplies controlled template markup. Untrusted text is escaped
//! before it is added to that markup; the title is escaped here.

const TEMPLATE: &str = include_str!("presentation_assets/page-shell.html");
const TITLE: &str = "__BEZ_PAGE_TITLE_45B4__";
const BODY: &str = "__BEZ_PAGE_BODY_45B4__";

pub(super) fn page(title: &str, trusted_body: &str) -> String {
    let (before_title, rest) = TEMPLATE.split_once(TITLE).expect("page shell title marker");
    let (between, after_body) = rest.split_once(BODY).expect("page shell body marker");
    let title = html_text(title);
    [before_title, &title, between, trusted_body, after_body].concat()
}

pub(super) fn html_text(value: &str) -> String {
    value
        .chars()
        .fold(String::with_capacity(value.len()), |mut html, ch| {
            match ch {
                '&' => html.push_str("&amp;"),
                '<' => html.push_str("&lt;"),
                '>' => html.push_str("&gt;"),
                '"' => html.push_str("&quot;"),
                '\'' => html.push_str("&#39;"),
                _ => html.push(ch),
            }
            html
        })
}

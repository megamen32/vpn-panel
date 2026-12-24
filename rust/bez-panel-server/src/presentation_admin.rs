//! Shared admin chrome; the route name is compared to fixed names, never emitted.
//! The body must be trusted template markup.

const TEMPLATE: &str = include_str!("presentation_assets/admin-layout.html");
const BODY: &str = "__BEZ_ADMIN_BODY_697E__";
const PAD: &str = "__BEZ_ADMIN_PAD_697E__";
const ACTIVE: &str = "__BEZ_ADMIN_ACTIVE_697E__";
const ROUTES: [&str; 8] = [
    "/admin",
    "/admin/tests",
    "/admin/vps",
    "/admin/devices",
    "/admin/network",
    "/admin/smart-dns",
    "/admin/router/desync",
    "/admin/tests",
];

pub(super) fn admin_layout(current_path: &str, trusted_body: &str) -> String {
    let (sidebar, after) = TEMPLATE.split_once(BODY).expect("admin layout body marker");
    let sidebar = sidebar.replacen(PAD, "    ", 1);
    let mut parts = sidebar.split(ACTIVE);
    let mut rendered = String::with_capacity(TEMPLATE.len() + trusted_body.len());
    rendered.push_str(parts.next().expect("admin layout"));
    for (path, suffix) in ROUTES.into_iter().zip(&mut parts) {
        if path == current_path {
            rendered.push_str("active");
        }
        rendered.push_str(suffix);
    }
    debug_assert!(parts.next().is_none());
    rendered.push_str(trusted_body);
    rendered.push_str(after);
    rendered
}

#[path = "../src/presentation_admin.rs"]
mod presentation_admin;
#[path = "../src/presentation_router_desync.rs"]
mod presentation_router_desync;
#[path = "../src/presentation_shell.rs"]
mod presentation_shell;

#[test]
fn sidebar_highlights_only_exact_routes_and_never_echoes_the_path() {
    for (path, count) in [
        ("/admin", 1),
        ("/admin/tests", 2),
        ("/admin/vps", 1),
        ("/admin/devices", 1),
        ("/admin/network", 1),
        ("/admin/smart-dns", 1),
        ("/admin/router/desync", 1),
        ("/admin/<invalid>", 0),
    ] {
        let html = presentation_admin::admin_layout(path, "<p>fixture</p>");
        assert_eq!(html.matches("sidebar-link active").count(), count, "{path}");
        assert_eq!(html.matches("<p>fixture</p>").count(), 1);
        assert!(!html.contains("<invalid>"));
    }
}

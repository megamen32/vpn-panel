//! Standalone driver for check-router-desync-parity.mjs.
#[path = "../src/presentation_admin.rs"]
mod presentation_admin;
#[path = "../src/presentation_router_desync.rs"]
mod presentation_router_desync;
#[path = "../src/presentation_shell.rs"]
mod presentation_shell;

fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let output = match args.first().map(String::as_str) {
        Some("sidebar") => presentation_admin::admin_layout(&args[1], "<p>fixture</p>"),
        Some("unavailable") => {
            presentation_router_desync::router_desync_unavailable(args.get(1).map(String::as_str))
        }
        _ => panic!("fixture mode required"),
    };
    print!("{output}");
}

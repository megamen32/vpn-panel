#[cfg(unix)]
use bez_panel_server::xray_sync;

#[cfg(unix)]
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), &'static str> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [worker] if worker == "--worker" => xray_sync::worker_stdio().await,
        _ => {
            let only = args.iter().find_map(|arg| arg.strip_prefix("--target="));
            if args
                .iter()
                .any(|arg| arg != "--apply" && !arg.starts_with("--target="))
            {
                return Err("usage: bez-xray-sync [--apply] [--target=ID]");
            }
            let db = xray_sync::open_pool().await?;
            xray_sync::reconcile(&db, only, args.iter().any(|arg| arg == "--apply")).await
        }
    }
}

#[cfg(not(unix))]
fn main() -> Result<(), &'static str> {
    Err("Xray membership sync requires a Unix target")
}

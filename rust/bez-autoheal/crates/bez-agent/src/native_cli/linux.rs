//! Linux: the client's commands read and check, the service comes next.
pub(crate) use super::plain::*;
use super::*;

const NOT_YET: &str = "BezVPN на Linux пока не умеет запускать подключение";

pub(super) fn loaded(_root: &Path) -> Result<bool> {
    Ok(false)
}
pub(super) fn stop_daemon(_root: &Path) -> Result<()> {
    Ok(())
}
pub(super) fn ensure_daemon(_root: &Path) -> Result<()> {
    Err(NOT_YET.into())
}
pub(super) fn engine_pid(_root: &Path) -> Result<u32> {
    Err(NOT_YET.into())
}
pub(super) fn apply_proxy(_root: &Path, _mode: &str) -> Result<()> {
    Err(NOT_YET.into())
}
pub(super) fn restore_proxy(_root: &Path) -> Result<()> {
    Ok(())
}
pub(super) fn resume_requested(_root: &Path) -> Result<bool> {
    Ok(false)
}
pub(super) fn network_context() -> Option<Value> {
    Some(
        json!({"key":"unknown","kind":"unknown","label":"Сеть не определена","evidence":"unknown","path":"unknown"}),
    )
}
pub(super) fn network_status(brief: bool) -> Result<String> {
    Ok(if brief {
        "unknown\n"
    } else {
        "Сеть: не определена\n"
    }
    .into())
}
pub(super) fn reading(_root: &Path, d: &DesktopSnapshot) -> Result<SystemReading> {
    Ok(SystemReading {
        running: d.socks_listening,
        connection: match (d.socks_listening, d.global_proxy_requested) {
            (false, false) => "off",
            (true, false) => "local",
            (_, true) => "unknown",
        },
        proxy_managed: false,
        proxy_error: None,
        network: json!({"available":false,"state":"unavailable","services":[],"ports":{"http":d.http_port,"socks":d.socks_port},"scopedDns":null}),
        smart_dns: no_smart_dns(),
    })
}
pub(super) const TAILSCALE_HELPER: bool = false;
pub(super) fn tailscale_invoke(
    _action: &str,
    _config: Option<&bez_platform::adapters::tailscale_smart::ClientConfig>,
) -> Result<Value> {
    Err("Tailscale Smart на этой системе пока недоступен".into())
}

//! Answers of a system that has no per-service network settings in BezVPN. Turning them off always succeeds, so a
//! shutdown stays the same everywhere; turning them on says it is not there.
use super::*;

const NO_CHECKS: &str = "Проверки Smart DNS настраиваются только на macOS";
const NO_HOSTS: &str = "Правка hosts на этой системе пока недоступна";
const NO_SERVICES: &str = "Настройки отдельных сетевых служб есть только на macOS";

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct DnsScope;

/// Why a command cannot be done here. Asked before anything is changed.
pub(super) fn refusal_without_network_services(words: &[&str]) -> Option<&'static str> {
    match words {
        ["connection" | "tray-connection", "vpn" | "smart-dns", ..] | ["vpn", "on", ..] => {
            full_tunnel::vpn_refusal()
        }
        ["service-prepare" | "service-smart-dns" | "service-dns-restore", ..] => Some(NO_SERVICES),
        ["smart-dns-health", rest @ ..] if rest != ["get"] => Some(NO_CHECKS),
        ["network-services", ..] => Some(NO_SERVICES),
        ["hosts", ..] => Some(NO_HOSTS),
        _ => None,
    }
}

/// The hold lies next to the state it stops.
pub(super) fn stop_mark() -> Result<PathBuf> {
    Ok(state_dir()?.join("STOP.json"))
}
pub(super) fn smart_dns_gave_up() -> bool {
    false
}
pub(super) fn dns_off(_root: &Path) -> Result<()> {
    Ok(())
}
pub(super) fn suspend_dns() -> Result<()> {
    Ok(())
}
pub(super) fn dns_scope(_root: &Path) -> Result<Option<DnsScope>> {
    Ok(None)
}
pub(super) fn apply_dns_scope(_root: &Path, _scope: &DnsScope, _policy: &Value) -> Result<()> {
    Err(NO_SERVICES.into())
}
pub(super) fn restore_service_dns(_root: &Path, _service: &str) -> Result<()> {
    Err(NO_SERVICES.into())
}
/// The defaults: the page shows them, and nothing here can change them.
pub(super) fn health_settings() -> Result<Value> {
    let mut settings = normalize_health(&json!({}))?;
    settings["needsPrivileges"] = json!(true);
    Ok(settings)
}
pub(super) fn apply_health_settings(_settings: &Value) -> Result<Value> {
    Err(NO_CHECKS.into())
}
pub(super) fn network_payload(_root: &Path) -> Result<Value> {
    Err(NO_SERVICES.into())
}
pub(super) fn change_network_service(_root: &Path, _request: &Value) -> Result<String> {
    Err(NO_SERVICES.into())
}
pub(super) fn hosts_apply(_root: &Path, _action: &str, _confirmed: bool) -> Result<String> {
    Err(NO_HOSTS.into())
}
pub(super) fn legacy_vpn_state_present() -> bool {
    false
}
pub(super) fn shutdown_verified(_root: &Path) -> Result<()> {
    Err("проверенное выключение доступно только на macOS".into())
}
/// The engine always runs under its supervisor on these systems.
pub(super) fn unsupervised_engine_pid() -> Result<u32> {
    Err("Xray requires its owned supervisor and child".into())
}

/// What has to be restarted when the runtime under it is replaced.
pub(super) struct Consumers {
    engine: bool,
}
impl Consumers {
    pub(super) fn capture(root: &Path) -> Result<Self> {
        Ok(Self {
            engine: loaded(root)?,
        })
    }
    pub(super) fn program(&self) -> Option<PathBuf> {
        None
    }
    pub(super) fn reload(&mut self, root: &Path) -> Result<()> {
        if self.engine {
            restart_daemon(root)?;
        }
        Ok(())
    }
    pub(super) fn restore(&mut self, root: &Path) -> Result<()> {
        self.reload(root)
    }
}

//! Linux: the engine is a service of the user's systemd, the network is read
//! from the kernel's own tables.
pub(super) use super::plain::*;
use super::*;
use bez_platform::adapters::linux_service::{Kind, Service};
use bez_platform::adapters::{linux_network, linux_process};
use linux_services::ENGINE;
pub(super) use linux_tunnel::{
    guarded, kill_switch, set_kill_switch, vpn_off_mode, vpn_on, vpn_setup,
};
pub(crate) use linux_tunnel::{vpn_installed, vpn_status};

/// The engine answers questions about its routes here.
const API_PORT: u16 = 28111;

pub(super) fn base_dir() -> Result<PathBuf> {
    let data = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute());
    Ok(match data {
        Some(path) => path,
        None => home()?.join(".local/share"),
    }
    .join("bezvpn"))
}
pub(super) fn log_file(root: &Path) -> Result<PathBuf> {
    Ok(root.join("runtime-jobs/bezvpn.log"))
}

pub(super) fn loaded(_root: &Path) -> Result<bool> {
    linux_services::loaded(ENGINE)
}
pub(super) fn stop_daemon(root: &Path) -> Result<()> {
    linux_services::stop(ENGINE)?;
    remove_if_exists(&root.join("native-xray-proxy-state.json"))
}
pub(super) fn engine_pid(_root: &Path) -> Result<u32> {
    linux_services::state(ENGINE)?
        .pid
        .ok_or_else(|| "Xray supervisor is not observed".into())
}
fn engine_identity(root: &Path) -> Result<u32> {
    let revision = bez_platform::runtime_update::hash_bytes(&read_file(
        &root.join("config.json"),
        MAX_FILE,
        false,
    )?);
    egress::owned_child_pid(root, &revision)
}
fn answers(root: &Path, desktop: &DesktopSnapshot) -> bool {
    engine_identity(root).is_ok_and(|pid| {
        linux_process::tcp_listeners_owned(pid, &[desktop.http_port, desktop.socks_port, API_PORT])
    })
}
fn text_path(path: PathBuf) -> Result<String> {
    path.into_os_string()
        .into_string()
        .map_err(|_| "путь к BezVPN содержит нечитаемые символы".into())
}
pub(super) fn ensure_daemon(root: &Path) -> Result<()> {
    progress::step(root, ProgressStage::Connecting);
    check_stop()?;
    let desktop = DesktopSnapshot::read(root)?;
    let mut arguments = vec![
        "proxy".into(),
        text_path(engine_binary(root).canonicalize()?)?,
        text_path(root.join("config.json").canonicalize()?)?,
    ];
    if linux_tunnel::requested(root)?.is_some() {
        arguments.push("past-tunnels".into());
    }
    linux_services::ensure(&Service {
        name: ENGINE,
        description: "BezVPN: подключение",
        kind: Kind::Daemon,
        program: native_runner()?,
        arguments,
        environment: vec![("XRAY_LOCATION_ASSET".into(), text_path(root.join("bin"))?)],
        log: log_file(root)?,
    })?;
    progress::step(root, ProgressStage::Verifying);
    let deadline = Instant::now() + Duration::from_secs(12);
    while !answers(root, &desktop) {
        if Instant::now() >= deadline {
            let _ = stop_daemon(root);
            return Err("ядро не открыло свои локальные порты: проверьте, не заняты ли они, и посмотрите `bez logs`".into());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    linux_tunnel::follow_servers(root)
}
pub(super) fn apply_proxy(root: &Path, mode: &str) -> Result<()> {
    linux_proxy::apply(root, mode)
}
pub(super) fn restore_proxy(root: &Path) -> Result<()> {
    linux_proxy::restore(root)
}
/// The system proxy exists only where the desktop has one.
pub(super) fn refusal(words: &[&str]) -> Option<&'static str> {
    match words {
        ["connection" | "tray-connection", "global" | "http" | "socks", ..] => {
            linux_proxy::desktop()
                .is_none()
                .then_some(linux_proxy::NO_DESKTOP)
        }
        ["connection" | "tray-connection", "vpn", ..] | ["vpn", "on", ..] => {
            (!vpn_installed()).then_some(linux_tunnel::NOT_SET_UP)
        }
        ["vpn", ..] => None,
        _ => refusal_without_network_services(words),
    }
}
/// systemd starts the enabled engine itself after a login or a reboot.
pub(super) fn resume_requested(_root: &Path) -> Result<bool> {
    Ok(false)
}
pub(super) fn network_context() -> Option<Value> {
    Some(linux_network::observe())
}
pub(super) fn network_status(brief: bool) -> Result<String> {
    let value = linux_network::observe();
    let label = value["label"].as_str().unwrap_or("Сеть не определена");
    Ok(if brief {
        format!("{label}\n")
    } else {
        format!("{value}\n")
    })
}
pub(super) fn reading(root: &Path, desktop: &DesktopSnapshot) -> Result<SystemReading> {
    let running = answers(root, desktop);
    let managed = linux_proxy::managed(root);
    let tunnel = linux_tunnel::observed(root);
    let mut network = linux_network::observe();
    network["available"] = json!(false);
    network["services"] = json!([]);
    Ok(SystemReading {
        running,
        connection: match (running, &managed) {
            // The desktop goes to a port where nobody answers.
            (_, Err(_)) | (false, Ok(true)) => "unknown",
            // Asked for and not there: it waits for the engine or for a network.
            _ if tunnel == Some(false) => "unknown",
            (true, _) if tunnel == Some(true) => "vpn",
            (false, _) => "off",
            (true, Ok(true)) => "global",
            (true, Ok(false)) => "local",
        },
        proxy_managed: running && managed.as_ref().is_ok_and(|managed| *managed),
        proxy_error: managed.err().map(|error| error.to_string()),
        network,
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

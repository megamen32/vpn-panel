//! The administrator's part of the full VPN on Windows: a service that this
//! user may start and stop since the one confirmation at its installation.
use super::super::*;
use bez_core::policy::full_tunnel::Request;
use bez_platform::adapters::{windows_native as os, windows_service as services};
use bez_platform::runtime_update::hash_bytes;
use bez_platform::tunnel_files as files;

pub(super) const NOT_SET_UP: &str =
    "Полному VPN один раз нужно разрешение администратора. Выполните: bezvpn vpn setup";
pub(super) const SETUP: &str = "bezvpn vpn setup";
pub(super) const ASKS_IN_A_WINDOW: bool = true;
pub(super) const ENGINE_NAME: &str = "xray.exe";
/// Who carries the tunnel, in the words of `bezvpn vpn on`.
pub(super) const BACKEND: &str = "xray";
pub(super) const PROGRAM_NAME: &str = "tunnel.exe";
/// The very first start also installs the driver of the network card.
const PATIENCE: Duration = Duration::from_secs(45);

/// What a working tunnel is reported as.
pub(super) fn running() -> VpnStatus {
    VpnStatus::NativeXray {
        interface: bez_core::policy::full_tunnel::CARD.into(),
    }
}
pub(super) fn programs() -> Result<PathBuf> {
    Ok(files::programs()?)
}
pub(super) fn protocol() -> Result<String> {
    text(&files::programs()?.join("protocol"))
}
/// A service that has died may have left "open" behind.
pub(super) fn status() -> Option<Value> {
    let bytes = fs::read(files::state().ok()?.join("status.json")).ok()?;
    services::running(files::SERVICE)
        .unwrap_or(false)
        .then(|| serde_json::from_slice(&bytes).ok())?
}
pub(super) fn on(request: &[u8]) -> Result<()> {
    let wish = files::wish()?;
    services::stop(files::SERVICE)?;
    fs::write(&wish, request)?;
    services::start(files::SERVICE)?;
    let asked = hash_bytes(request);
    let deadline = Instant::now() + PATIENCE;
    let mut reason = "служба BezVPN не отвечает".to_owned();
    while Instant::now() < deadline {
        if let Some(status) = status().filter(|status| status["asked"] == asked) {
            if status["phase"] == "open" {
                return Ok(());
            }
            if let Some(text) = status["reason"].as_str() {
                text.clone_into(&mut reason);
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let asked = serde_json::from_slice::<Request>(request)?;
    if asked.kill_switch {
        return Err(format!("полный VPN не включился: {reason}. Интернет закрыт, потому что включён kill switch, BezVPN продолжает пробовать").into());
    }
    off()?;
    let mode = asked.names.as_ref().map_or("полный VPN", |_| "Smart DNS");
    Err(format!("{mode} не включился: {reason}").into())
}
/// A service that finds no wish opens whatever the kill switch had closed and
/// ends. It is asked every time: a crash may have left the doors shut.
pub(super) fn off() -> Result<()> {
    remove_if_exists(&files::wish()?)?;
    services::stop(files::SERVICE)?;
    if !services::exists(files::SERVICE)? {
        return Ok(());
    }
    services::start(files::SERVICE)?;
    services::stop(files::SERVICE)?;
    let left = text(&files::state()?.join("status.json"))
        .ok()
        .and_then(|status| serde_json::from_str::<Value>(&status).ok())
        .and_then(|status| status["reason"].as_str().map(str::to_owned));
    left.map_or(Ok(()), |reason| Err(reason.into()))
}
pub(super) fn uninstall() -> Result<()> {
    elevated(&["tunnel".into(), "uninstall".into()])
}
/// Where the files of a new version lie for the administrator's part.
pub(super) fn renewal_folder() -> Result<PathBuf> {
    Ok(files::renewal()?)
}
/// The tunnel may have to open twice: with the new version, and with the old one
/// if the new one does not work.
pub(super) fn renew(_folder: &Path) -> Result<()> {
    services::start(files::UPDATER)?;
    if !services::ended(files::UPDATER, Duration::from_secs(150))? {
        return Err("служба обновления BezVPN не заканчивает работу".into());
    }
    match text(&files::renewal_result()?)? {
        reason if reason.is_empty() => Ok(()),
        reason => Err(reason.into()),
    }
}
fn elevated(words: &[String]) -> Result<()> {
    let runner = native_runner()?;
    let folder = runner.parent().ok_or("runtime directory is missing")?;
    if os::run_elevated(&runner, words, folder)? == 0 {
        return Ok(());
    }
    let reason = files::state()
        .ok()
        .and_then(|state| fs::read_to_string(state.join("install-error.txt")).ok())
        .unwrap_or_default();
    Err(format!("полный VPN не настроен {reason}").trim_end().into())
}
/// Windows asks for a confirmation in its own window.
pub(super) fn setup(engine: &Path) -> Result<()> {
    let engine = engine.to_str().ok_or("нечитаемый путь")?;
    elevated(&[
        "tunnel".into(),
        "install".into(),
        engine.into(),
        os::user_sid()?,
    ])
}

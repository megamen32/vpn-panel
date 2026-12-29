//! The administrator's part of the full VPN on Linux, asked through `sudo`.
//! The right to ask was given once.
use super::super::*;

pub(super) const NOT_SET_UP: &str =
    "Полному VPN один раз нужен пароль администратора. Выполните в терминале: bezvpn vpn setup";
pub(super) const SETUP: &str = "bezvpn vpn setup";
/// `sudo` asks in the terminal.
pub(super) const ASKS_IN_A_WINDOW: bool = false;
pub(super) const ENGINE_NAME: &str = "xray";
/// Who carries the tunnel, in the words of `bezvpn vpn on`.
pub(super) const BACKEND: &str = "xray";
pub(super) const PROGRAM_NAME: &str = "tunnel";
/// Installed by the administrator, belongs to root.
const PROGRAMS: &str = "/usr/local/lib/bezvpn";
const PHASE: &str = "/run/bezvpn/status.json";

/// What a working tunnel is reported as.
pub(super) fn running() -> VpnStatus {
    VpnStatus::NativeXray {
        interface: bez_core::policy::full_tunnel::CARD.into(),
    }
}
pub(super) fn programs() -> Result<PathBuf> {
    Ok(PROGRAMS.into())
}
pub(super) fn protocol() -> Result<String> {
    text(&Path::new(PROGRAMS).join("protocol"))
}
pub(super) fn status() -> Option<Value> {
    serde_json::from_slice(&fs::read(PHASE).ok()?).ok()
}
/// Words of the administrator's part. It answers for people.
fn ask(action: &str, input: Option<&[u8]>, seconds: u64) -> Result<()> {
    let program = Path::new(PROGRAMS).join("tunnel");
    let words = ["tunnel", action];
    let result = if uid() == 0 {
        run(&program, &words, input, seconds)
    } else {
        let program = program.to_str().ok_or("нечитаемый путь")?;
        let sudo = Path::new("/usr/bin/sudo");
        run(sudo, &["-n", program, "tunnel", action], input, seconds)
    }?;
    if result.status == 0 {
        return Ok(());
    }
    if result.stderr.contains("password is required") {
        return Err(NOT_SET_UP.into());
    }
    let reason = result.stderr.trim();
    Err(reason.strip_prefix("BezVPN: ").unwrap_or(reason).into())
}
pub(super) fn on(request: &[u8]) -> Result<()> {
    ask("on", Some(request), 30)
}
pub(super) fn off() -> Result<()> {
    ask("off", None, 30)
}
pub(super) fn uninstall() -> Result<()> {
    ask("uninstall", None, 30)
}
/// Where the files of a new version lie for the administrator's part.
pub(super) fn renewal_folder() -> Result<PathBuf> {
    Ok(state_dir()?.join("administrator-update"))
}
/// The tunnel may have to open twice: with the new version, and with the old one
/// if the new one does not work.
pub(super) fn renew(folder: &Path) -> Result<()> {
    let folder = folder.to_str().ok_or("нечитаемый путь")?;
    ask("update", Some(folder.as_bytes()), 90)
}
/// Asks for the password in the terminal and installs the part.
pub(super) fn setup(engine: &Path) -> Result<()> {
    let runner = native_runner()?;
    let mut command = if uid() == 0 {
        std::process::Command::new(&runner)
    } else {
        let mut sudo = std::process::Command::new("/usr/bin/sudo");
        sudo.arg("--").arg(&runner);
        sudo
    };
    let done = command
        .args(["tunnel", "install"])
        .arg(engine)
        .status()
        .map_err(|error| format!("не удалось запустить sudo: {error}"))?;
    if !done.success() {
        return Err("полный VPN не настроен".into());
    }
    Ok(())
}

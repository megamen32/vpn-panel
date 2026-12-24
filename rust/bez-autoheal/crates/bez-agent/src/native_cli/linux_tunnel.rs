//! The full VPN of this user: asks the administrator's part, which was allowed
//! once, to open or close the tunnel.
use super::*;
use bez_core::policy::full_tunnel::{servers, Request};

pub(super) const NOT_SET_UP: &str =
    "Полному VPN один раз нужен пароль администратора. Выполните в терминале: bezvpn vpn setup";
/// Installed by the administrator, belongs to root.
const PROGRAMS: &str = "/usr/local/lib/bezvpn";
const PHASE: &str = "/run/bezvpn/status.json";
/// The version of the administrator's part this client can talk to.
const PROTOCOL: &str = "1";
/// What this user asked for. While it is there the engine keeps out of the
/// tunnel it carries.
const REQUEST: &str = "full-tunnel.json";
const KILL_SWITCH: &str = "kill-switch";

pub(crate) fn vpn_installed() -> bool {
    text(&Path::new(PROGRAMS).join("protocol")).is_ok_and(|found| found.trim() == PROTOCOL)
}
pub(super) fn requested(root: &Path) -> Result<Option<Request>> {
    let path = root.join(REQUEST);
    if !path.exists() {
        return Ok(None);
    }
    Ok(Some(serde_json::from_slice(&read_file(
        &path, 1_048_576, true,
    )?)?))
}
fn wanted(root: &Path) -> Result<Request> {
    let config: Value =
        serde_json::from_slice(&read_file(&root.join("config.json"), MAX_FILE, false)?)?;
    Request {
        socks_port: DesktopSnapshot::read(root)?.socks_port,
        servers: servers(&config),
        kill_switch: kill_switch(root),
    }
    .checked()
    .map_err(Into::into)
}
fn phase(expected: &str) -> bool {
    fs::read(PHASE)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
        .is_some_and(|value| value["phase"] == expected)
}
fn open() -> bool {
    phase("open")
}
/// `None` while the full VPN is not asked for, else whether it works.
pub(super) fn observed(root: &Path) -> Option<bool> {
    match requested(root) {
        Ok(None) => None,
        Ok(Some(_)) => Some(open()),
        Err(_) => Some(false),
    }
}

/// Words of the administrator's part. It answers for people.
fn administrator(action: &str, input: Option<&[u8]>) -> Result<()> {
    let program = Path::new(PROGRAMS).join("tunnel");
    let words = ["tunnel", action];
    let result = if uid() == 0 {
        run(&program, &words, input, 30)
    } else {
        let program = program.to_str().ok_or("нечитаемый путь")?;
        let sudo = Path::new("/usr/bin/sudo");
        run(sudo, &["-n", program, "tunnel", action], input, 30)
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
fn ask(root: &Path, request: &Request) -> Result<()> {
    let bytes = serde_json::to_vec(request)?;
    atomic_write(&root.join(REQUEST), &bytes)?;
    administrator("on", Some(&bytes))
}

pub(crate) fn vpn_status() -> Result<VpnStatus> {
    Ok(match observed(&state_dir()?) {
        Some(true) => VpnStatus::SingBox,
        Some(false) => VpnStatus::Configured,
        None if vpn_installed() => VpnStatus::Disabled,
        None => VpnStatus::Unavailable,
    })
}
pub(super) fn vpn_on(root: &Path, requested: &str) -> Result<()> {
    if !matches!(requested, "auto" | "sing-box") {
        return Err("на Linux полный VPN включается через sing-box".into());
    }
    let request = wanted(root)?;
    atomic_write(&root.join(REQUEST), &serde_json::to_vec(&request)?)?;
    let result = ensure_daemon(root).and_then(|()| {
        if open() {
            Ok(())
        } else {
            administrator("on", Some(&serde_json::to_vec(&request)?))
        }
    });
    if let Err(error) = result {
        // The administrator's part holds the internet closed and goes on trying.
        if !(request.kill_switch && phase("waiting")) {
            vpn_off_mode(root, true)?;
        }
        return Err(error);
    }
    Ok(())
}
pub(super) fn vpn_off_mode(root: &Path, resume_local: bool) -> Result<()> {
    if !root.join(REQUEST).exists() {
        return Ok(());
    }
    administrator("off", None)?;
    remove_if_exists(&root.join(REQUEST))?;
    if resume_local && loaded(root)? {
        ensure_daemon(root)?;
    }
    Ok(())
}
/// Another subscription or port: the tunnel has to know the new servers.
pub(super) fn follow_servers(root: &Path) -> Result<()> {
    let Some(before) = requested(root)? else {
        return Ok(());
    };
    let now = wanted(root)?;
    if now == before {
        return Ok(());
    }
    ask(root, &now)
}

pub(super) fn kill_switch(root: &Path) -> bool {
    text(&root.join(KILL_SWITCH)).is_ok_and(|value| value.trim() == "enabled=1")
}
/// The tunnel was asked for and nothing may go around it.
pub(super) fn guarded(root: &Path) -> bool {
    kill_switch(root) && observed(root).is_some()
}
pub(super) fn set_kill_switch(root: &Path, on: bool) -> Result<()> {
    let value = format!("enabled={}\n", u8::from(on));
    atomic_write(&root.join(KILL_SWITCH), value.as_bytes())?;
    follow_servers(root)
}

/// Asks for the password in the terminal and installs the administrator's part.
pub(super) fn vpn_setup(root: &Path) -> Result<()> {
    let engine = root.join("bin/sing-box");
    if !engine.is_file() {
        return Err(
            "в этой установке нет sing-box: скачайте BezVPN для Linux заново и запустите setup"
                .into(),
        );
    }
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
        .arg(&engine)
        .status()
        .map_err(|error| format!("не удалось запустить sudo: {error}"))?;
    if !done.success() {
        return Err("полный VPN не настроен".into());
    }
    Ok(())
}
/// Takes the administrator's part away together with its rights.
pub(crate) fn uninstall() -> Result<()> {
    if vpn_installed() {
        administrator("uninstall", None)?;
    }
    Ok(())
}

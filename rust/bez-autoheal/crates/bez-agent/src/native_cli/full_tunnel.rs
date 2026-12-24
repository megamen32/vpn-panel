//! The full VPN of this user: asks the administrator's part, which was allowed
//! once, to open or close the tunnel.
use super::*;
use bez_core::policy::full_tunnel::{servers, Request};

#[cfg(target_os = "linux")]
#[path = "linux_administrator.rs"]
mod administrator;
#[cfg(windows)]
#[path = "windows_administrator.rs"]
mod administrator;
use administrator::HAS_KILL_SWITCH;

/// The version of the administrator's part this client can talk to.
const PROTOCOL: &str = "1";
/// What this user asked for. While it is there the engine keeps out of the
/// tunnel it carries.
const REQUEST: &str = "full-tunnel.json";
const KILL_SWITCH: &str = "kill-switch";

pub(crate) fn vpn_installed() -> bool {
    administrator::protocol().is_ok_and(|found| found.trim() == PROTOCOL)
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
    administrator::status().is_some_and(|value| value["phase"] == expected)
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

fn ask(root: &Path, request: &Request) -> Result<()> {
    let bytes = serde_json::to_vec(request)?;
    atomic_write(&root.join(REQUEST), &bytes)?;
    administrator::on(&bytes)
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
        return Err("на этой системе полный VPN включается через sing-box".into());
    }
    let request = wanted(root)?;
    atomic_write(&root.join(REQUEST), &serde_json::to_vec(&request)?)?;
    let result = ensure_daemon(root).and_then(|()| {
        if open() {
            Ok(())
        } else {
            administrator::on(&serde_json::to_vec(&request)?)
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
    administrator::off()?;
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
    HAS_KILL_SWITCH && text(&root.join(KILL_SWITCH)).is_ok_and(|value| value.trim() == "enabled=1")
}
/// The tunnel was asked for and nothing may go around it.
pub(super) fn guarded(root: &Path) -> bool {
    kill_switch(root) && observed(root).is_some()
}
pub(super) fn set_kill_switch(root: &Path, on: bool) -> Result<()> {
    if !HAS_KILL_SWITCH {
        return Err("kill switch на этой системе пока недоступен".into());
    }
    let value = format!("enabled={}\n", u8::from(on));
    atomic_write(&root.join(KILL_SWITCH), value.as_bytes())?;
    follow_servers(root)
}

/// Asks the administrator once and installs their part.
pub(super) fn vpn_setup(root: &Path) -> Result<()> {
    let engine = root.join("bin").join(administrator::SING_BOX_NAME);
    if !engine.is_file() {
        return Err(
            "в этой установке нет sing-box: скачайте BezVPN заново и установите поверх".into(),
        );
    }
    administrator::setup(&engine)
}
pub(super) fn tunnel_offer(root: &Path) -> VpnOffer {
    let engine = root.join("bin").join(administrator::SING_BOX_NAME);
    if vpn_installed() {
        VpnOffer {
            kill_switch: HAS_KILL_SWITCH.then(|| kill_switch(root)),
            ..VpnOffer::default()
        }
    } else if engine.is_file() {
        VpnOffer {
            setup: Some(administrator::SETUP),
            setup_here: administrator::ASKS_IN_A_WINDOW,
            ..VpnOffer::default()
        }
    } else {
        VpnOffer::default()
    }
}
/// Why the full VPN cannot be switched on here yet.
pub(super) fn vpn_refusal() -> Option<&'static str> {
    (!vpn_installed()).then_some(administrator::NOT_SET_UP)
}
/// Takes the administrator's part away together with its rights.
#[cfg_attr(windows, allow(dead_code))]
pub(crate) fn uninstall() -> Result<()> {
    if vpn_installed() {
        administrator::uninstall()?;
    }
    Ok(())
}

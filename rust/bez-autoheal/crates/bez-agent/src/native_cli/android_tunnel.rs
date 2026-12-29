//! The full VPN on Android. The system opens the tunnel for the application,
//! and the engine's supervisor takes it from there (`native_xray/android_tun.rs`).
//! This file only keeps what the person asked for.
use super::android::{answers, ask, supervised};
use super::*;
use bez_core::policy::release::Release;

/// While it is there, the engine carries the tunnel.
const REQUEST: &str = "full-tunnel";
const NO_SMART_DNS: &str =
    "На Android режим Smart DNS не нужен: VPN сам разделяет сайты по правилам";

pub(super) fn requested(root: &Path) -> bool {
    root.join(REQUEST).exists()
}
/// `None` while no tunnel is asked for, else whether it works.
pub(super) fn observed(root: &Path) -> Option<bool> {
    requested(root).then(|| {
        supervised(root, true)
            && DesktopSnapshot::read(root).is_ok_and(|desktop| answers(root, &desktop))
    })
}
pub(crate) fn vpn_installed() -> bool {
    true
}
pub(crate) fn vpn_status() -> Result<VpnStatus> {
    Ok(match observed(&state_dir()?) {
        Some(true) => VpnStatus::NativeXray {
            interface: "tun0".into(),
        },
        Some(false) => VpnStatus::Configured,
        None => VpnStatus::Disabled,
    })
}
pub(super) fn vpn_on(root: &Path, backend: &str) -> Result<()> {
    if !matches!(backend, "auto" | "xray") {
        return Err("на Android VPN работает через Xray".into());
    }
    // The system shows its question once; the person may take their time.
    ask(root, "permit", Duration::from_secs(90))?;
    atomic_write(&root.join(REQUEST), b"vpn\n")?;
    ensure_daemon(root).or_else(|error| {
        vpn_off_mode(root, false)?;
        Err(error)
    })
}
pub(super) fn vpn_off_mode(root: &Path, resume_local: bool) -> Result<()> {
    if !requested(root) {
        return Ok(());
    }
    let engine = loaded(root)?;
    remove_if_exists(&root.join(REQUEST))?;
    stop_daemon(root)?;
    ask(root, "close", Duration::from_secs(10))?;
    if resume_local && engine {
        ensure_daemon(root)?;
    }
    Ok(())
}
pub(super) fn smart_dns_on(_root: &Path, _service: Option<&str>) -> Result<()> {
    Err(NO_SMART_DNS.into())
}
pub(super) fn smart_dns_refusal() -> &'static str {
    NO_SMART_DNS
}
/// "Always-on VPN" of Android does this better than a program can.
pub(super) fn kill_switch(_root: &Path) -> bool {
    false
}
pub(super) fn guarded(_root: &Path) -> bool {
    false
}
pub(super) fn set_kill_switch(_root: &Path, _on: bool) -> Result<()> {
    Err("Включите «Постоянная VPN» для BezVPN в настройках Android".into())
}
pub(super) fn vpn_setup(_root: &Path) -> Result<()> {
    Ok(())
}
pub(super) fn vpn_refusal() -> Option<&'static str> {
    None
}
pub(super) fn tunnel_offer(_root: &Path) -> VpnOffer {
    VpnOffer::default()
}
/// There is no separate part to renew.
pub(crate) fn renew(_release: &Release, _lay: impl Fn(&Path) -> Result<()>) -> Result<()> {
    Ok(())
}

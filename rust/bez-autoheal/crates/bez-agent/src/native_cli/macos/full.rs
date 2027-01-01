//! The whole computer through BezVPN: the engine with an interface of its own.
use super::*;

pub(super) fn native_interface(root: &Path) -> Result<Option<String>> {
    native_interface_with_timeout(root, Duration::from_secs(3))
}
pub(crate) fn native_interface_with_timeout(
    root: &Path,
    timeout: Duration,
) -> Result<Option<String>> {
    let runner = native_runner()?;
    if !runner.is_file() {
        return Ok(None);
    }
    let result = run_with_timeout(
        &runner,
        &[
            "status",
            root.join("config.json")
                .to_str()
                .ok_or("invalid config path")?,
        ],
        None,
        timeout,
    )?;
    let name = result.stdout.trim();
    if result.status == 0 && bez_platform::adapters::macos_xray::is_utun_name(name) {
        Ok(Some(name.into()))
    } else {
        Ok(None)
    }
}
const LEGACY_MIGRATION: &str = "native-fallback-migration.json";

pub(crate) fn legacy_vpn_state_present() -> bool {
    [
        "vpn-tun.json",
        "native-fallback-owner.json",
        LEGACY_MIGRATION,
        "native-fallback-pending.json",
    ]
    .iter()
    .map(|name| Path::new(SUPPORT).join(name))
    .chain([system_plist(TUNNEL_SERVICE)])
    .any(|path| path.symlink_metadata().is_ok())
}
pub(super) fn legacy_vpn_loaded() -> Result<bool> {
    Ok(run(
        Path::new("/bin/launchctl"),
        &["print", &system_target(TUNNEL_SERVICE)],
        None,
        4,
    )?
    .status
        == 0)
}
pub(crate) fn vpn_status() -> Result<VpnStatus> {
    if let Some(interface) = native_interface(&state_dir()?)? {
        return Ok(VpnStatus::NativeXray { interface });
    }
    let r = run(
        Path::new("/bin/launchctl"),
        &["print", &system_target(TUNNEL_SERVICE)],
        None,
        4,
    )?;
    if r.status == 0 && r.stdout.contains("state = running") {
        Ok(VpnStatus::SingBox)
    } else if xray_job_is_native()? || system_plist(TUNNEL_SERVICE).exists() {
        Ok(VpnStatus::Configured)
    } else {
        Ok(VpnStatus::Disabled)
    }
}
pub(crate) fn vpn_off_mode(root: &Path, resume_local: bool) -> Result<()> {
    cleanup_steps(vec![
        (
            "native Xray TUN",
            Box::new(|| {
                if xray_job_is_native()? {
                    let previous = read_file(&xray_job()?, MAX_FILE, false)?;
                    write_xray_job(root, false)?;
                    stop_daemon(root)?;
                    if resume_local && check_stop().is_ok() {
                        if let Err(error) = ensure_daemon(root) {
                            atomic_write(&xray_job()?, &previous)?;
                            let _ = ensure_daemon(root);
                            return Err(error);
                        }
                    }
                    if native_interface(root)?.is_some() {
                        return Err("native Xray TUN stop readback failed".into());
                    }
                }
                Ok(())
            }),
        ),
        (
            "sing-box VPN",
            Box::new(|| {
                if legacy_vpn_state_present() || legacy_vpn_loaded()? {
                    privileged("vpn-off", None, 45)?;
                    if legacy_vpn_state_present() || legacy_vpn_loaded()? {
                        return Err("VPN stop readback failed".into());
                    }
                }
                Ok(())
            }),
        ),
    ])
}
pub(crate) fn wait_native_interface(
    timeout: Duration,
    mut observe: impl FnMut(Duration) -> Result<Option<String>>,
    mut stop: impl FnMut() -> Result<()>,
    mut now: impl FnMut() -> Instant,
    mut sleep: impl FnMut(Duration),
) -> Result<String> {
    let deadline = now() + timeout;
    loop {
        stop()?;
        let remaining = deadline.saturating_duration_since(now());
        if remaining.is_zero() {
            return Err("native Xray TUN did not become ready".into());
        }
        let observed = observe(remaining.min(Duration::from_secs(3)))?;
        stop()?;
        let remaining = deadline.saturating_duration_since(now());
        if remaining.is_zero() {
            return Err("native Xray TUN did not become ready".into());
        }
        if let Some(interface) = observed {
            return Ok(interface);
        }
        sleep(remaining.min(Duration::from_millis(100)));
    }
}
pub(super) fn native_vpn_probe(root: &Path) -> Result<()> {
    let interface = wait_native_interface(
        NATIVE_XRAY_READY_TIMEOUT,
        |remaining| native_interface_with_timeout(root, remaining),
        check_stop,
        Instant::now,
        std::thread::sleep,
    )?;
    check_stop()?;
    let output = checked(
        Path::new("/usr/bin/curl"),
        &[
            "-q",
            "-4",
            "--noproxy",
            "*",
            "--silent",
            "--show-error",
            "--connect-timeout",
            "4",
            "--max-time",
            "8",
            "--output",
            "/dev/null",
            "--write-out",
            "%{http_code} %{remote_ip}",
            "https://t.me/",
        ],
        None,
        10,
    )?;
    check_stop()?;
    let mut fields = output.split_whitespace();
    let code = fields.next().ok_or("native VPN probe has no HTTP status")?;
    let peer = fields
        .next()
        .ok_or("native VPN probe has no peer")?
        .parse::<IpAddr>()?
        .to_string();
    if !code.starts_with(['2', '3']) {
        return Err("native VPN HTTPS check failed".into());
    }
    let route = checked(
        Path::new("/sbin/route"),
        &["-n", "get", "-inet", &peer],
        None,
        4,
    )?;
    if !route.lines().any(|l| {
        l.trim()
            .strip_prefix("interface:")
            .is_some_and(|v| v.trim() == interface)
    }) {
        return Err("native VPN probe did not use the owned tunnel".into());
    }
    check_stop()?;
    Ok(())
}
pub(crate) fn vpn_on(root: &Path, requested: &str) -> Result<()> {
    check_stop()?;
    if !matches!(requested, "auto" | "xray") {
        return Err("macOS VPN requires Xray (auto|xray)".into());
    }
    ensure_daemon(root)?;
    let migration = Path::new(SUPPORT).join(LEGACY_MIGRATION).try_exists()?;
    let native_active = native_interface(root)?.is_some();
    if native_active && !migration {
        return Ok(());
    }
    if !native_runner()?.is_file() {
        return Err("native Xray runner is not installed".into());
    }
    privileged("native-check", None, 4)?;
    dns_off(root)?;
    let previous_job = read_file(&xray_job()?, MAX_FILE, false)?;
    let previous_native = xray_job_is_native()?;
    let previous_legacy = migration || legacy_vpn_loaded()?;
    if previous_legacy {
        privileged("vpn-pause", None, 45)?;
    }
    let action = (|| -> Result<()> {
        // A retry can find Xray already up but not yet verified.
        if !native_active {
            write_xray_job(root, true)?;
            restart_daemon(root)?;
        }
        native_vpn_probe(root)?;
        if previous_legacy {
            privileged("vpn-off", None, 45)?;
        }
        Ok(())
    })();
    if let Err(error) = action {
        let rollback = (|| -> Result<()> {
            if migration && previous_native {
                // A partially activated Xray job is not the previous VPN.
                write_xray_job(root, false)?;
            } else {
                atomic_write(&xray_job()?, &previous_job)?;
            }
            restart_daemon(root)?;
            if previous_native && !migration {
                native_vpn_probe(root)?;
            }
            if previous_legacy {
                privileged("vpn-on", None, 45)?;
                if !legacy_vpn_loaded()? {
                    return Err("previous VPN did not return".into());
                }
            }
            Ok(())
        })();
        return match rollback {
            Ok(()) => Err(format!("{error}; previous VPN restored").into()),
            Err(e) => Err(format!("{error}; rollback failed: {e}").into()),
        };
    }
    Ok(())
}

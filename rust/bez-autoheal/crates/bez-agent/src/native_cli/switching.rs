//! From one way of connecting to another, and back when it does not work.
use super::*;

pub(super) type CleanupStep<'a> = (&'a str, Box<dyn FnOnce() -> Result<()> + 'a>);
pub(super) fn cleanup_steps(steps: Vec<CleanupStep<'_>>) -> Result<()> {
    let mut failures = Vec::new();
    for (name, operation) in steps {
        if let Err(error) = operation() {
            failures.push(format!("{name}: {error}"));
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(format!("cleanup incomplete; {}", failures.join("; ")).into())
    }
}
pub(super) fn shutdown(root: &Path) -> Result<()> {
    #[cfg(windows)]
    atomic_write(&root.join("connection-requested"), b"off\n")?;
    cleanup_steps(vec![
        (
            "Tailscale Smart restoration",
            Box::new(|| tailscale::restore_if_configured(root)),
        ),
        ("DNS restoration", Box::new(|| dns_off(root))),
        ("VPN shutdown", Box::new(|| vpn_off_mode(root, false))),
        ("system proxy restoration", Box::new(|| restore_proxy(root))),
        ("Xray shutdown", Box::new(|| stop_daemon(root))),
    ])
}

pub(super) fn vpn_off(root: &Path) -> Result<()> {
    vpn_off_mode(root, true)
}

pub(super) fn everyday_mode() -> &'static str {
    if system::refusal(&["connection", "global"]).is_none() {
        "global"
    } else if system::refusal(&["connection", "vpn"]).is_none() {
        "vpn"
    } else {
        "local"
    }
}
pub(super) fn connection(root: &Path, mode: &str) -> Result<String> {
    verified(root, mode, || apply_connection(root, mode))
}
/// Applies a mode and gives the network back when it carries no traffic.
pub(super) fn verified<T>(root: &Path, mode: &str, apply: impl FnOnce() -> Result<T>) -> Result<T> {
    let target = verification::canonical(mode);
    let previous = verification::observed(root);
    let output = apply().inspect_err(|_| verification::switch_failed(root, target, &previous))?;
    progress::step(root, ProgressStage::Verifying);
    verification::settle(root, target, &previous)?;
    Ok(output)
}
pub(super) fn apply_connection(root: &Path, mode: &str) -> Result<String> {
    if !matches!(
        mode,
        "smart-dns" | "local" | "global" | "http" | "socks" | "vpn"
    ) {
        return Err("unsupported connection mode".into());
    }
    tailscale::restore_if_configured(root)?;
    match mode {
        "smart-dns" => {
            progress::step(root, ProgressStage::Connecting);
            smart_dns_on(root, None)?;
        }
        "local" => {
            dns_off(root)?;
            vpn_off(root)?;
            restore_proxy(root)?;
            ensure_daemon(root)?;
        }
        "global" | "http" | "socks" => {
            let target = if mode == "global" {
                DesktopSnapshot::read(root)?.proxy_mode
            } else {
                mode.into()
            };
            dns_off(root)?;
            vpn_off(root)?;
            ensure_daemon(root)?;
            apply_proxy(root, &target)?;
            if let Err(e) = atomic_write(
                &root.join("proxy-mode"),
                format!("mode={target}\n").as_bytes(),
            ) {
                let _ = restore_proxy(root);
                return Err(e);
            }
        }
        "vpn" => {
            progress::step(root, ProgressStage::Connecting);
            vpn_on(root, "auto")?;
            restore_proxy(root)?;
        }
        _ => return Err("connection expects off|local|global|http|socks|vpn|smart-dns".into()),
    }
    #[cfg(windows)]
    atomic_write(
        &root.join("connection-requested"),
        format!("{mode}\n").as_bytes(),
    )?;
    Ok(format!("BezVPN: connection {mode}\n"))
}

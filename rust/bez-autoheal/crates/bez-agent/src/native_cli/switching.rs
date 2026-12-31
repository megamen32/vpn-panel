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
    bez_platform::policy::connection_check::preferred_mode(cfg!(target_os = "macos"), |mode| {
        system::refusal(&["connection", mode]).is_none()
    })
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
/// What goes through the VPN: the rules and the first way that carries them.
pub(super) fn change_mode(root: &Path, name: &str) -> Result<String> {
    use bez_platform::policy::route_mode::{plan, RouteMode};
    let mode = RouteMode::parse(name).ok_or("mode expects smart|except-ru|full|proxy")?;
    let before = DesktopSnapshot::read(root)?.profile;
    let connected = verification::observed(root);
    let steps = plan(mode, &before, &connected, |way| {
        system::refusal(&["connection", way]).is_none()
    })
    .ok_or("На этом компьютере пока нечем подключить этот режим. Разрешите полный VPN: bezvpn vpn setup")?;
    if let Some(profile) = steps.profile {
        change_profile(root, profile, false).or_else(|error| {
            // The panel is away; the rules it gave last were checked then.
            if error.to_string() == "confirmation_required:profile-cache" {
                change_profile(root, profile, true)
            } else {
                Err(error)
            }
        })?;
    }
    if steps.ways.is_empty() {
        // Already connected like that, and now it is what the person wants.
        verification::dismiss(root, verification::canonical(&connected));
    }
    if let Err(error) = first_working(&steps.ways, |way| connection(root, way)) {
        // The connection went back, so the rules go back with it.
        if steps.profile.is_some() {
            let _ = change_profile(root, &before, true);
        }
        return Err(error);
    }
    Ok(format!("Что через VPN: {}\n", mode.id()))
}
/// Tries the ways in their order. The last failure is the one to report.
fn first_working(ways: &[&str], mut connect: impl FnMut(&str) -> Result<String>) -> Result<()> {
    let mut failure = None;
    for way in ways {
        check_stop()?;
        match connect(way) {
            Ok(_) => return Ok(()),
            Err(error) => failure = Some(error),
        }
    }
    failure.map_or(Ok(()), Err)
}
/// The connection to return to when the person opens BezVPN after a full stop.
const AFTER_QUIT: &str = "resume-connection";
pub(super) fn quit(root: &Path) -> Result<()> {
    let connected = verification::observed(root);
    execute(&["off".into()])?;
    if !matches!(connected.as_str(), "off" | "unknown") {
        atomic_write(&root.join(AFTER_QUIT), connected.as_bytes())?;
    }
    Ok(())
}
/// Once, and only if the person has not connected in another way meanwhile.
pub(super) fn resume(root: &Path) -> Result<()> {
    let note = root.join(AFTER_QUIT);
    let Ok(wanted) = read_file(&note, 64, false) else {
        return Ok(());
    };
    fs::remove_file(&note)?;
    if verification::observed(root) == "off" {
        let wanted = String::from_utf8(wanted)?.trim().to_owned();
        execute(&["connection".into(), wanted])?;
    }
    Ok(())
}
/// Smart DNS broke while it was in use: the same mode goes on through the VPN.
pub(super) fn leave_smart_dns(root: &Path) -> Result<()> {
    let lost = verification::lost_smart_dns(root);
    if lost || verification::observed(root) == "smart-dns" {
        if let Some(refusal) = system::refusal(&["connection", "vpn"]) {
            if lost {
                // On record, so that this is tried once and the person sees it.
                verification::switch_failed(root, "vpn", "local");
            }
            return Err(refusal.to_string().into());
        }
        connection(root, "vpn")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_local_smart_dns_probe_tries_vpn_while_direct_mode_stays_local() {
        use bez_platform::policy::{
            connection_check::{self, Choice, Evidence, Exit, Problem, Step, SETTLE_MS},
            route_mode::{plan, RouteMode},
        };

        // Ordinary connectivity and the Xray exit both work. Only the local
        // selected-answer path failed, so waiting for another server won't help.
        let check = connection_check::begin("smart-dns", "local", None, 0);
        let evidence = Evidence {
            engine: true,
            path: false,
            exit: Exit::Active,
            direct: true,
        };
        let choice = Choice {
            automatic: true,
            guarded: false,
        };
        let local = |evidence| connection_check::decide(&check, choice, evidence, SETTLE_MS);
        assert_eq!(local(evidence), Step::Restore(Problem::Path));
        assert_eq!(connection_check::fallback(&check, Problem::Path), "local");
        assert_eq!(
            local(Evidence {
                path: true,
                ..evidence
            }),
            Step::Confirm
        );
        assert_eq!(
            local(Evidence {
                direct: false,
                ..evidence
            }),
            Step::Hold
        );

        let smart = plan(RouteMode::Smart, "smart", "local", |_| true).unwrap();
        let mut tried = Vec::new();
        first_working(&smart.ways, |way| {
            tried.push(way.to_owned());
            match (way, local(evidence)) {
                ("smart-dns", Step::Restore(Problem::Path)) => Err("local path failed".into()),
                ("vpn", _) => Ok(String::new()),
                _ => panic!("unexpected connection: {way}"),
            }
        })
        .unwrap();
        assert_eq!(tried, ["smart-dns", "vpn"]);

        let proxy_only = plan(RouteMode::Proxy, "smart", "off", |_| true).unwrap();
        assert_eq!(proxy_only.ways, ["local"]);
        assert_eq!(proxy_only.profile, None);
    }

    #[test]
    fn the_next_way_is_tried_only_after_a_failure() {
        let mut tried = Vec::new();
        let mut go = |ways: &[&str], working: &str| {
            tried.clear();
            let done = first_working(ways, |way| {
                tried.push(way.to_owned());
                if way == working {
                    Ok(String::new())
                } else {
                    Err(way.into())
                }
            });
            (done.map_err(|error| error.to_string()), tried.join(" "))
        };
        let ways = ["smart-dns", "vpn", "global"];
        assert_eq!(go(&ways, "smart-dns"), (Ok(()), "smart-dns".into()));
        assert_eq!(go(&ways, "vpn"), (Ok(()), "smart-dns vpn".into()));
        assert_eq!(
            go(&ways[..2], ""),
            (Err("vpn".into()), "smart-dns vpn".into())
        );
        assert_eq!(go(&[], ""), (Ok(()), String::new()));
    }
}

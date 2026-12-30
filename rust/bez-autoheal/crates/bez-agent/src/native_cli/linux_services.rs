//! Starts and stops the client's services through the user's own systemd.
use super::*;
use bez_platform::adapters::linux_service::{
    parse_state, unit_folder, units, Kind, Service, State, STATE_QUERY,
};

pub(crate) const ENGINE: &str = "bezvpn";
pub(crate) const PAGE: &str = "bezvpn-page";
pub(crate) const UPDATE: &str = "bezvpn-update";

/// Runs a program of the user's session. Over SSH or sudo the address of the
/// session's systemd and message bus may be missing.
pub(crate) fn in_session(program: &Path, args: &[&str], seconds: u64) -> Result<ProcessResult> {
    let runtime =
        std::env::var("XDG_RUNTIME_DIR").unwrap_or_else(|_| format!("/run/user/{}", uid()));
    let bus = std::env::var("DBUS_SESSION_BUS_ADDRESS")
        .unwrap_or_else(|_| format!("unix:path={runtime}/bus"));
    let place = format!("XDG_RUNTIME_DIR={runtime}");
    let bus = format!("DBUS_SESSION_BUS_ADDRESS={bus}");
    let program = program.to_str().ok_or("нечитаемый путь к программе")?;
    let mut command = vec![place.as_str(), bus.as_str(), "LC_ALL=C.UTF-8", program];
    command.extend(args);
    run(Path::new("/usr/bin/env"), &command, None, seconds)
}
fn systemctl(args: &[&str], seconds: u64) -> Result<ProcessResult> {
    let program = ["/usr/bin/systemctl", "/bin/systemctl"]
        .into_iter()
        .map(Path::new)
        .find(|path| path.is_file())
        .ok_or("BezVPN на Linux работает через systemd, а на этом компьютере его нет")?;
    let command = [&["--user", "--no-pager"], args].concat();
    let result = in_session(program, &command, seconds)?;
    if result.status != 0 && result.stderr.contains("Failed to connect to bus") {
        return Err("Службы этого пользователя не запущены. Войдите в систему под ним или один раз выполните: sudo loginctl enable-linger $USER".into());
    }
    Ok(result)
}
/// A variable that the desktop gave to the user's services.
pub(crate) fn session_variable(name: &str) -> Option<String> {
    let result = systemctl(&["show-environment"], 5).ok()?;
    (result.status == 0).then_some(())?;
    result.stdout.lines().find_map(|line| {
        line.strip_prefix(name)?
            .strip_prefix('=')
            .map(str::to_owned)
    })
}
fn done(args: &[&str], seconds: u64) -> Result<()> {
    let result = systemctl(args, seconds)?;
    if result.status == 0 {
        return Ok(());
    }
    Err(format!(
        "systemd не выполнил «{}»: {}",
        args.join(" "),
        result.stderr.trim().chars().take(300).collect::<String>()
    )
    .into())
}

fn folder() -> Result<PathBuf> {
    Ok(unit_folder(
        std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from),
        &home()?,
    ))
}
/// The unit that is switched on: a timed job runs through its timer.
fn switch(name: &str) -> String {
    if name == UPDATE {
        format!("{name}.timer")
    } else {
        format!("{name}.service")
    }
}

pub(crate) fn state(name: &str) -> Result<State> {
    let result = systemctl(&["show", STATE_QUERY, &switch(name)], 5)?;
    if result.status != 0 {
        return Err(format!("cannot inspect the {name} service").into());
    }
    parse_state(&result.stdout).map_err(Into::into)
}
/// On also means "enabled": a crashed service that waits for its next attempt
/// was not switched off.
pub(crate) fn loaded(name: &str) -> Result<bool> {
    Ok(state(name)?.active)
}

/// Writes the service files and says whether anything changed.
fn write(service: &Service<'_>) -> Result<bool> {
    let folder = folder()?;
    fs::create_dir_all(&folder)?;
    let changed = units(service)?
        .into_iter()
        .map(|unit| {
            let path = folder.join(&unit.file);
            if fs::read(&path).is_ok_and(|old| old == unit.text.as_bytes()) {
                return Ok(false);
            }
            atomic_write(&path, unit.text.as_bytes()).map(|()| true)
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(changed.contains(&true))
}
/// Brings a service to its current text and running, now and after a reboot.
pub(crate) fn ensure(service: &Service<'_>) -> Result<()> {
    let unit = switch(service.name);
    let folder = folder()?;
    let differs = units(service)?.iter().any(|unit| {
        fs::read(folder.join(&unit.file)).map_or(true, |old| old != unit.text.as_bytes())
    });
    let before = state(service.name)?;
    // systemd must not reload a changed ExecStart while its old command is
    // running: the old command list can disappear before restart is issued.
    let stopped_for_update = differs && before.active && service.kind == Kind::Daemon;
    if stopped_for_update {
        done(&["stop", &unit], 25)?;
    }
    let changed = write(service)?;
    if changed {
        done(&["daemon-reload"], 15)?;
    }
    let before = state(service.name)?;
    if !before.enabled {
        done(&["enable", &unit], 15)?;
    }
    if let Some(folder) = service.log.parent() {
        fs::create_dir_all(folder)?;
    }
    if stopped_for_update || !before.active {
        done(&["start", &unit], 20)
    } else {
        Ok(())
    }
}

/// Stops a service now and for the next reboots. Its file stays: `ensure`
/// brings it back.
pub(crate) fn stop(name: &str) -> Result<()> {
    let unit = switch(name);
    if folder()?.join(&unit).exists() {
        done(&["disable", "--now", &unit], 25)?;
        if name == UPDATE {
            // Its timer does not take an update that is already running with it.
            done(&["stop", &format!("{name}.service")], 25)?;
        }
        // A failed attempt left behind would be reported as a broken service.
        let _ = systemctl(&["reset-failed", &unit, &format!("{name}.service")], 5);
    }
    if loaded(name)? {
        return Err(format!("the {name} service did not stop").into());
    }
    Ok(())
}

/// Removes the service files after everything has stopped.
pub(crate) fn forget() -> Result<()> {
    let folder = folder()?;
    for name in [ENGINE, PAGE, UPDATE] {
        for ending in ["service", "timer"] {
            remove_if_exists(&folder.join(format!("{name}.{ending}")))?;
        }
    }
    done(&["daemon-reload"], 15)
}

/// Runs a timed service once, without waiting for its timer.
pub(crate) fn start_now(name: &str) -> Result<()> {
    done(&["start", "--no-block", &format!("{name}.service")], 10)
}

/// Lets the user's services run without an open session. Many systems allow it
/// to everyone; where they do not, the client works after a login.
pub(crate) fn keep_after_logout() -> bool {
    let answer = |args: &[&str]| run(Path::new("/usr/bin/loginctl"), args, None, 10);
    answer(&["--no-ask-password", "enable-linger"]).is_ok_and(|reply| reply.status == 0)
        && answer(&["show-user", &uid().to_string(), "--property=Linger"])
            .is_ok_and(|reply| reply.stdout.trim() == "Linger=yes")
}

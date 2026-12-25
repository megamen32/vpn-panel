//! Linux: the page and the update check are services of the user's systemd.
use super::*;
use crate::native_cli::linux_services::{self, PAGE, UPDATE};
use bez_platform::adapters::linux_service::{Kind, Service};

pub(super) use super::command::LAUNCHER;
/// Desktops show tray icons differently or not at all: the page is enough.
pub(super) const WITH_TRAY: bool = false;
pub(super) use super::plain_services::{capture, reload, restore};

fn name(label: &str) -> Result<&'static str> {
    match label {
        WEB_LABEL => Ok(PAGE),
        UPDATE_LABEL => Ok(UPDATE),
        _ => Err("на Linux значка в панели нет, управление на странице: bezvpn web".into()),
    }
}
pub(super) fn loaded(label: &str) -> Result<bool> {
    match name(label) {
        Ok(name) => linux_services::loaded(name),
        Err(_) => Ok(false),
    }
}
pub(super) fn stop_service(label: &str) -> Result<()> {
    match name(label) {
        Ok(name) => linux_services::stop(name),
        Err(_) => Ok(()),
    }
}
pub(super) fn ensure_service(label: &str, _enable: bool) -> Result<()> {
    stop_latch()?;
    let root = native_cli::state_dir()?;
    let (description, kind, arguments): (_, _, &[&str]) = match label {
        WEB_LABEL => (
            "BezVPN: страница управления",
            Kind::Daemon,
            &["serve", "--port", "28110"],
        ),
        _ => (
            "BezVPN: проверка обновлений",
            Kind::Timed { every_seconds: 900 },
            &["auto-update", "run"],
        ),
    };
    let name = name(label)?;
    let place = |path: PathBuf| -> Result<String> {
        path.into_os_string()
            .into_string()
            .map_err(|_| "путь к BezVPN содержит нечитаемые символы".into())
    };
    linux_services::ensure(&Service {
        name,
        description,
        kind,
        program: stable_binary("bez")?,
        arguments: arguments.iter().map(|word| (*word).to_owned()).collect(),
        environment: vec![
            ("BEZ_DESKTOP_STATE_DIR".into(), place(root.clone())?),
            ("BEZ_XRAY_CONFIG".into(), place(root.join("config.json"))?),
            ("BEZ_RUNTIME_ROOT".into(), place(runtime_root()?)?),
        ],
        log: root.join(format!("runtime-jobs/{name}.log")),
    })
}
pub(super) fn kick_update() -> Result<()> {
    linux_services::start_now(UPDATE)
}
pub(super) fn authorize_components() -> Result<String> {
    Err("На Linux отдельное разрешение не нужно: BezVPN работает от имени пользователя".into())
}
pub(super) fn opened_as_application(_args: &[String]) -> bool {
    false
}
/// Opens the page where there is a desktop; over SSH its address is enough.
pub(super) fn open_dashboard(place: &str) -> Result<()> {
    let desktop = ["WAYLAND_DISPLAY", "DISPLAY"]
        .iter()
        .any(|name| std::env::var_os(name).is_some_and(|value| !value.is_empty()));
    if desktop && Path::new("/usr/bin/xdg-open").is_file() {
        let _ = native_cli::run(
            Path::new("/usr/bin/xdg-open"),
            &[&format!("http://127.0.0.1:28110/{place}")],
            None,
            10,
        );
    }
    Ok(())
}
/// Without this mark systemd starts the user's services only after a login.
pub(super) fn after_first_start() -> Result<String> {
    let allowed = linux_services::keep_after_logout();
    Ok(if allowed {
        String::new()
    } else {
        "BezVPN запустится после входа в систему. Чтобы он работал и до входа, один раз выполните: sudo loginctl enable-linger $USER\n".into()
    })
}

/// Stops everything and removes the programs. Settings stay unless asked for.
pub(super) fn remove(settings_too: bool) -> Result<String> {
    native_cli::execute(&["off".into()])?;
    // Chrome must not look for a program that is gone; what another copy has
    // told Chrome stays.
    let _ = native_cli::browser_registration(&["remove".into()]);
    native_cli::full_tunnel::uninstall()?;
    for label in [UPDATE_LABEL, WEB_LABEL] {
        stop_service(label)?;
    }
    native_cli::linux_services::forget()?;
    let launcher = home()?.join(".local/bin").join(system::LAUNCHER);
    let programs = runtime_root()?;
    if fs::read_link(&launcher).is_ok_and(|target| target.starts_with(&programs)) {
        fs::remove_file(&launcher)?;
    }
    if programs.exists() {
        fs::remove_dir_all(&programs)?;
    }
    let root = native_cli::state_dir()?;
    Ok(if settings_too {
        if root.exists() {
            fs::remove_dir_all(&root)?;
        }
        "BezVPN удалён вместе с настройками.\n".into()
    } else {
        format!(
            "BezVPN удалён. Настройки и подписки остались в {}\n",
            root.display()
        )
    })
}

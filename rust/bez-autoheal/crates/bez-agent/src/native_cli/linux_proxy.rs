//! Switches the desktop's system proxy and gives the earlier one back.
use super::*;
use bez_platform::adapters::linux_proxy::{
    self as proxy, in_force, kde_file, read, restored, wanted, write_arguments, Desktop, Kind,
    Setting,
};
use serde::Serialize;

const JOURNAL: &str = "linux-proxy.json";
const SCHEMA: &str = "bez.linux.proxy.v1";
pub(super) const NO_DESKTOP: &str = "BezVPN не знает, где эта система хранит прокси: он умеет GNOME, KDE и близкие к ним. Включите «Локальный прокси» и укажите его адрес в программе";

/// Written before the first change, so an interrupted one can be undone.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Journal {
    schema: String,
    desktop: Desktop,
    previous: Vec<Setting>,
    applied: Vec<Setting>,
}
fn journal(root: &Path) -> Result<Option<Journal>> {
    let path = root.join(JOURNAL);
    if !path.exists() {
        return Ok(None);
    }
    let value: Journal = serde_json::from_slice(&read_file(&path, 262_144, true)?)?;
    if value.schema != SCHEMA {
        return Err("неизвестная запись о системном прокси".into());
    }
    Ok(Some(value))
}

fn tool(names: &[&str]) -> Option<PathBuf> {
    names
        .iter()
        .map(|name| Path::new("/usr/bin").join(name))
        .find(|path| path.is_file())
}
fn writer(desktop: Desktop) -> Option<PathBuf> {
    match desktop {
        Desktop::Gnome => tool(&["gsettings"]),
        Desktop::Kde => tool(&["kwriteconfig6", "kwriteconfig5"]),
    }
}
/// The services start before the desktop, so its name is asked from systemd,
/// which learns it when the desktop starts.
pub(super) fn desktop() -> Option<Desktop> {
    linux_services::session_variable("XDG_CURRENT_DESKTOP")
        .or_else(|| std::env::var("XDG_CURRENT_DESKTOP").ok())
        .and_then(|names| proxy::desktop(&names))
        .filter(|desktop| writer(*desktop).is_some())
}
fn listing(desktop: Desktop) -> Result<String> {
    match desktop {
        Desktop::Gnome => checked_session(
            &writer(desktop).ok_or(NO_DESKTOP)?,
            &["list-recursively", "org.gnome.system.proxy"],
        ),
        Desktop::Kde => {
            let file = kde_file(
                std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from),
                &home()?,
            );
            match fs::read(&file) {
                Ok(bytes) => Ok(String::from_utf8_lossy(&bytes).into_owned()),
                Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(String::new()),
                Err(error) => Err(error.into()),
            }
        }
    }
}
fn checked_session(program: &Path, args: &[&str]) -> Result<String> {
    let result = linux_services::in_session(program, args, 5)?;
    if result.status != 0 {
        return Err(format!(
            "система не дала изменить прокси: {}",
            result.stderr.trim().chars().take(200).collect::<String>()
        )
        .into());
    }
    Ok(result.stdout)
}
fn write(desktop: Desktop, settings: &[Setting]) -> Result<()> {
    let program = writer(desktop).ok_or(NO_DESKTOP)?;
    for item in settings {
        let arguments = write_arguments(desktop, item);
        checked_session(
            &program,
            &arguments.iter().map(String::as_str).collect::<Vec<_>>(),
        )?;
    }
    if desktop == Desktop::Kde {
        // Running programs read the file again; new ones do it anyway.
        if let Some(bus) = tool(&["dbus-send"]) {
            let _ = checked_session(
                &bus,
                &[
                    "--type=signal",
                    "/KIO/Scheduler",
                    "org.kde.KIO.Scheduler.reparseSlaveConfiguration",
                    "string:",
                ],
            );
        }
    }
    Ok(())
}

pub(super) fn apply(root: &Path, mode: &str) -> Result<()> {
    check_stop()?;
    let ports = DesktopSnapshot::read(root)?;
    let kind = match mode {
        "http" => Kind::Http(ports.http_port),
        "socks" => Kind::Socks(ports.socks_port),
        _ => return Err("неизвестный вид системного прокси".into()),
    };
    let desktop = desktop().ok_or(NO_DESKTOP)?;
    // Our own earlier proxy must not become the one to give back.
    restore(root)?;
    let applied = wanted(desktop, kind);
    let previous = read(desktop, &listing(desktop)?, &applied);
    let record = Journal {
        schema: SCHEMA.into(),
        desktop,
        previous,
        applied,
    };
    atomic_write(&root.join(JOURNAL), &serde_json::to_vec(&record)?)?;
    let result = write(desktop, &record.applied).and_then(|()| {
        if in_force(
            &read(desktop, &listing(desktop)?, &record.applied),
            &record.applied,
        ) {
            atomic_write(&root.join("proxy-state"), b"# bez-proxy-managed-linux-v1\n")
        } else {
            Err("система не сохранила прокси".into())
        }
    });
    result.map_err(|error| match restore(root) {
        Ok(()) => error,
        Err(second) => format!("{error}; прежний прокси не вернулся: {second}").into(),
    })
}
pub(super) fn restore(root: &Path) -> Result<()> {
    if let Some(record) = journal(root)? {
        let look = || -> Result<Vec<Setting>> {
            Ok(read(
                record.desktop,
                &listing(record.desktop)?,
                &record.applied,
            ))
        };
        let back = restored(&look()?, &record.applied, &record.previous);
        write(record.desktop, &back)?;
        if !restored(&look()?, &record.applied, &record.previous).is_empty() {
            return Err("прежний системный прокси не вернулся".into());
        }
        remove_if_exists(&root.join(JOURNAL))?;
    }
    remove_if_exists(&root.join("proxy-state"))
}
/// Whether the desktop goes through us now. Without our record nothing is asked.
pub(super) fn managed(root: &Path) -> Result<bool> {
    let Some(record) = journal(root)? else {
        return Ok(false);
    };
    Ok(in_force(
        &read(record.desktop, &listing(record.desktop)?, &record.applied),
        &record.applied,
    ))
}

//! Per-user Windows desktop lifecycle. Policy and update transactions stay shared.
use super::*;
use bez_core::policy::search_path;
use bez_platform::adapters::windows_desktop::{self as desktop, Shortcut};
use bez_platform::adapters::windows_registry::{self as registry, Value as Entry};
use bez_platform::adapters::{windows_launcher, windows_native as os, windows_service};

/// The name people type.
pub(super) const LAUNCHER: &str = "bezvpn";
pub(super) const WITH_TRAY: bool = true;
/// Where Windows keeps its list of the programs of this user.
const PROGRAM_ENTRY: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\BezVPN";
/// What starts with Windows, and what the person has switched off there.
const STARTUP: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const STARTUP_CHOICE: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run";
const NAME: &str = "BezVPN";
/// The name of 1.4 in the start with Windows and in the Start menu.
const OLD_NAME: &str = "Bez";
pub(super) use super::plain_services::{capture, reload, restore};

pub(super) fn authorize_components() -> Result<String> {
    Err("Windows requests network privileges when the selected network mode needs them".into())
}
/// The update watcher notices the request by itself.
pub(super) fn kick_update() -> Result<()> {
    Ok(())
}

pub(super) fn loaded(label: &str) -> Result<bool> {
    Ok(os::job_running(&native_cli::state_dir()?, label)?.is_some())
}
pub(super) fn stop_service(label: &str) -> Result<()> {
    Ok(os::stop_job(&native_cli::state_dir()?, label)?)
}
pub(super) fn ensure_service(label: &str, _enable: bool) -> Result<()> {
    stop_latch()?;
    let (binary, args): (&str, &[&str]) = match label {
        WEB_LABEL => ("bez", &["serve", "--port", "28110"]),
        TRAY_LABEL => ("bez-tray", &[]),
        UPDATE_LABEL => ("bez", &["auto-update", "watch"]),
        _ => return Err("invalid Windows desktop job".into()),
    };
    let root = native_cli::state_dir()?;
    os::secure_directory(&root)?;
    let program = stable_binary(binary)?;
    // The watcher outlives the update that it made. Until it was replaced, every
    // later wish to update was refused because of its old release.
    if label == UPDATE_LABEL
        && os::job_running(&root, label)?.is_some()
        && !os::job_uses_executable(&root, label, &program)?
    {
        os::stop_job(&root, label)?;
    }
    let environment = vec![
        (
            "BEZ_DESKTOP_STATE_DIR".to_owned(),
            root.to_string_lossy().into_owned(),
        ),
        (
            "BEZ_XRAY_CONFIG".to_owned(),
            root.join("config.json").to_string_lossy().into_owned(),
        ),
        (
            "BEZ_RUNTIME_ROOT".to_owned(),
            runtime_root()?.to_string_lossy().into_owned(),
        ),
    ];
    os::start_job(
        &root,
        label,
        &program,
        &args.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
        &environment,
    )?;
    Ok(())
}
pub(super) fn opened_as_application(_args: &[String]) -> bool {
    false
}
pub(super) fn open_dashboard(place: &str) -> Result<()> {
    #[link(name = "shell32")]
    unsafe extern "system" {
        fn ShellExecuteW(
            window: *mut std::ffi::c_void,
            verb: *const u16,
            file: *const u16,
            args: *const u16,
            directory: *const u16,
            show: i32,
        ) -> isize;
    }
    let verb = "open\0".encode_utf16().collect::<Vec<_>>();
    let url = format!("http://127.0.0.1:28110/{place}\0")
        .encode_utf16()
        .collect::<Vec<_>>();
    if unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            url.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            1,
        )
    } <= 32
    {
        return Err("Windows could not open the BezVPN dashboard".into());
    }
    Ok(())
}
fn bin() -> Result<PathBuf> {
    Ok(native_cli::state_dir()?.join("bin"))
}
/// Starts the installed version without a console window.
fn window_command(words: &str) -> Result<String> {
    let program = bin()?.join(windows_launcher::WITHOUT_CONSOLE);
    Ok(format!("\"{}\" {words}", program.display()))
}
pub(super) fn command_launcher() -> Result<PathBuf> {
    let launcher = bin()?.join(windows_launcher::FOR_COMMANDS);
    // A client of 1.4 that updates itself has no launcher of this kind yet.
    if !launcher.is_file() {
        put_launchers(&installed_release()?)?;
    }
    Ok(launcher)
}
pub(super) fn launcher_identity() -> Result<String> {
    checked(
        &command_launcher()?.to_string_lossy(),
        &["runtime", "identity", "--json"],
        None,
        10,
    )
}
fn installed_release() -> Result<PathBuf> {
    Ok(runtime_update::current_directory(&runtime_root()?)?.ok_or("BezVPN is not installed")?)
}
fn put_launchers(release: &Path) -> Result<()> {
    let bin = bin()?;
    os::secure_directory(&bin)?;
    windows_launcher::put(&bin, release)?;
    // REMOVE_AFTER(2027-03-25): the command `bez` of 1.4; `bezvpn` replaces it.
    let old_command = "@\"%~dp0bezvpn.exe\" %*\r\n";
    write_private(&bin.join("bez.cmd"), old_command.as_bytes())
}
/// Every start, by Windows or by the person, brings the launchers to the
/// installed version and moves a client that has updated itself from 1.4 to the
/// new names. What the person has taken away does not come back.
pub(super) fn keep_registered() -> Result<()> {
    let bin = bin()?;
    if !bin.is_dir() {
        return Ok(());
    }
    put_launchers(&installed_release()?)?;
    let old_startup = registry::user(STARTUP)?
        .map(|startup| startup.value(OLD_NAME))
        .transpose()?
        .flatten();
    if old_startup.is_some() {
        add_to_startup()?;
    }
    if old_shortcut()?.exists() {
        add_shortcut()?;
    }
    forget_old_names()?;
    list_program()
}
fn forget_file(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error.into()),
        _ => Ok(()),
    }
}
fn register_startup() -> Result<()> {
    add_to_startup()?;
    add_shortcut()?;
    change_search_path(|list, folder| search_path::with(list, folder))?;
    forget_old_names()?;
    list_program()
}
fn add_to_startup() -> Result<()> {
    let command = Entry::text(&window_command("runtime start")?);
    registry::user_to_change(STARTUP)?.set(NAME, &command)?;
    // Whoever has switched the start off in the settings of Windows keeps it off.
    if let Some(choices) = registry::user(STARTUP_CHOICE)? {
        if let Some(choice) = choices.value(OLD_NAME)? {
            registry::user_to_change(STARTUP_CHOICE)?.set(NAME, &choice)?;
        }
    }
    Ok(())
}
fn add_shortcut() -> Result<()> {
    let root = native_cli::state_dir()?;
    // The programs live in a folder that changes with every version, so the
    // shortcut takes its icon from a file with a constant place.
    let icon = root.join("bez.ico");
    write_private(&icon, include_bytes!("../../../../assets/icon/app.ico"))?;
    let shortcut = Shortcut {
        program: &bin()?.join(windows_launcher::WITHOUT_CONSOLE),
        arguments: "web",
        folder: &root,
        icon: &icon,
    };
    Ok(desktop::save_shortcut(&shortcut, &shortcut_place()?)?)
}
fn old_shortcut() -> Result<PathBuf> {
    Ok(windows_service::start_menu()?
        .join(OLD_NAME)
        .join("Bez.lnk"))
}
fn shortcut_place() -> Result<PathBuf> {
    Ok(windows_service::start_menu()?.join(format!("{NAME}.lnk")))
}
fn change_search_path(change: impl Fn(&str, &str) -> String) -> Result<()> {
    let variables = registry::user_to_change("Environment")?;
    let old = variables.value("Path")?;
    let list = old.as_ref().and_then(Entry::as_text).unwrap_or_default();
    let new = change(&list, &bin()?.to_string_lossy());
    if new == list {
        return Ok(());
    }
    let new = old.map_or_else(
        || Entry::text_with_variables(&new),
        |old| old.with_text(&new),
    );
    variables.set("Path", &new)?;
    desktop::variables_changed();
    Ok(())
}
/// What 1.4 has left under its own name; the script goes last, the others ran it.
fn forget_old_names() -> Result<()> {
    forget_startup_of(OLD_NAME)?;
    let shortcut = old_shortcut()?;
    forget_file(&shortcut)?;
    // Stays when it holds something else.
    let _ = shortcut.parent().map(fs::remove_dir);
    forget_file(&bin()?.join("bez.ps1"))
}
fn forget_startup_of(name: &str) -> Result<()> {
    [STARTUP, STARTUP_CHOICE]
        .into_iter()
        .try_for_each(|path| match registry::user(path)? {
            Some(_) => Ok(registry::user_to_change(path)?.forget(name)?),
            None => Ok(()),
        })
}
/// Puts BezVPN into the list of installed programs in the settings of Windows.
fn list_program() -> Result<()> {
    let root = native_cli::state_dir()?;
    let entry = registry::user_to_change(PROGRAM_ENTRY)?;
    [
        ("DisplayName", Entry::text(NAME)),
        (
            "DisplayIcon",
            Entry::text(&root.join("bez.ico").to_string_lossy()),
        ),
        ("InstallLocation", Entry::text(&root.to_string_lossy())),
        ("UninstallString", Entry::text(&window_command("remove")?)),
        ("NoModify", Entry::number(1)),
        ("NoRepair", Entry::number(1)),
    ]
    .iter()
    .try_for_each(|(name, value)| Ok(entry.set(name, value)?))
}
/// Undoes `register_startup`, whatever is left of it.
fn forget_startup() -> Result<()> {
    forget_startup_of(NAME)?;
    forget_file(&shortcut_place()?)?;
    forget_old_names()?;
    change_search_path(|list, folder| search_path::without(list, folder))?;
    Ok(registry::forget_user(PROGRAM_ENTRY)?)
}
/// A program that works cannot delete its own file, so the console of Windows
/// repeats it from outside until the folders are gone.
fn delete_after_us(folders: &[PathBuf]) -> Result<()> {
    use std::os::windows::process::CommandExt;
    // The folder comes through a variable: its name is never read as a command.
    const PATIENT: &str = r#"/d /v:on /s /c "for /l %i in (1,1,150) do @if exist "!BEZ_GONE!" (rmdir /s /q "!BEZ_GONE!" & "%SystemRoot%\System32\ping.exe" -n 2 127.0.0.1)""#;
    folders.iter().try_for_each(|folder| {
        // Without a window, and it outlives the console it was started from.
        std::process::Command::new(os::system_executable("cmd.exe")?)
            .raw_arg(PATIENT)
            .env("BEZ_GONE", folder)
            .current_dir(std::env::temp_dir())
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .creation_flags(0x0800_0000 | 0x0000_0200)
            .spawn()?;
        Ok(())
    })
}
/// Gives the network back and takes the client away. The administrator is asked
/// only when they have installed the part of the full VPN.
pub(super) fn remove(settings_too: bool) -> Result<String> {
    let root = native_cli::state_dir()?;
    let programs = runtime_root()?;
    if !programs.join("current.json").is_file() {
        return Err(format!("в {} нет установленного BezVPN", root.display()).into());
    }
    native_cli::execute(&["off".into()])?;
    // Chrome must not look for a program that is gone; what another copy has
    // told Chrome stays.
    let _ = native_cli::browser_registration(&["remove".into()]);
    native_cli::full_tunnel::uninstall()?;
    for label in [UPDATE_LABEL, TRAY_LABEL, WEB_LABEL] {
        stop_service(label)?;
    }
    forget_startup()?;
    if settings_too {
        delete_after_us(&[programs, root])?;
        return Ok("BezVPN удалён вместе с настройками.\n".into());
    }
    let left = root.display().to_string();
    forget_file(&root.join("bez.ico"))?;
    delete_after_us(&[programs, root.join("bin")])?;
    Ok(format!(
        "BezVPN удалён. Настройки и подписки остались в {left}\n"
    ))
}
pub(super) fn bootstrap(directory: &Path, start_desktop: bool) -> Result<String> {
    stop_latch()?;
    native_cli::check_account()?;
    let manifest = runtime_update::verify_bundle(directory)?;
    verify_identity(directory, &manifest)?;
    let root = native_cli::state_dir()?;
    os::secure_directory(&root)?;
    let runtime = runtime_root()?;
    let previous = runtime_update::current_manifest(&runtime)?;
    let old_launchers = Launchers::now()?;
    put_launchers(directory)?;
    let result = install_with_start(
        directory,
        previous.as_ref().map(|m| m.source_commit.as_str()),
        start_desktop,
        &[],
    );
    if let Err(error) = result {
        old_launchers.put_back()?;
        return Err(error);
    }
    if start_desktop {
        register_startup()?;
    }
    result
}
/// What was in `bin` before an installation that may not succeed.
struct Launchers(Vec<(PathBuf, Option<Vec<u8>>)>);
impl Launchers {
    fn now() -> Result<Self> {
        let bin = bin()?;
        [
            windows_launcher::FOR_COMMANDS,
            windows_launcher::WITHOUT_CONSOLE,
            "bez.cmd",
        ]
        .into_iter()
        .map(|name| {
            let place = bin.join(name);
            let bytes = place
                .is_file()
                .then(|| read_small(&place, 128 * 1024 * 1024))
                .transpose()?;
            Ok((place, bytes))
        })
        .collect::<Result<Vec<_>>>()
        .map(Self)
    }
    fn put_back(self) -> Result<()> {
        self.0
            .into_iter()
            .try_for_each(|(place, bytes)| match bytes {
                Some(bytes) => Ok(windows_launcher::put_bytes(&place, &bytes)?),
                None => forget_file(&place),
            })
    }
}
pub(super) fn watch_updates() -> Result<String> {
    let mut next = Instant::now();
    let mut last_request = None;
    loop {
        let request = fs::metadata(native_cli::state_dir()?.join("auto-update-request"))
            .ok()
            .and_then(|m| m.modified().ok());
        let requested = request.is_some();
        if request.is_some() && request != last_request || Instant::now() >= next {
            last_request = request;
            // Resolve again after every activation; an old watcher never pins the
            // next update to its own executable. The child owns the store lock.
            if requested || update_enabled()? {
                let result = checked(
                    &stable_binary("bez")?.to_string_lossy(),
                    &["auto-update", "run"],
                    None,
                    600,
                );
                if let Err(error) = result {
                    let _ = save_update("error", None, Some(error.to_string()));
                }
            }
            next = Instant::now() + Duration::from_secs(900);
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

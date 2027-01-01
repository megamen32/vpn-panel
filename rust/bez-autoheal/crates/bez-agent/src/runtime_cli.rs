//! Native desktop lifecycle and verified complete-client updates.
#[cfg(target_os = "android")]
mod android;
#[cfg(all(unix, not(target_os = "android")))]
mod command;
mod engine_files;
#[cfg(target_os = "android")]
pub(crate) use android::prepare;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(any(target_os = "macos", all(test, unix)))]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
mod macos;
#[cfg(any(target_os = "macos", all(test, unix)))]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
mod macos_services;
#[cfg(not(target_os = "macos"))]
mod plain_services;
mod root_code;
mod setup;
mod signed_update;
#[cfg(windows)]
mod windows;
use crate::native_cli::{self, Error, Result};
#[cfg(target_os = "android")]
use android as system;
use bez_platform::runtime_update::{self, Manifest};
#[cfg(all(unix, not(target_os = "android")))]
pub(crate) use command::keep_command;
#[cfg(target_os = "linux")]
use linux as system;
#[cfg(target_os = "macos")]
use macos as system;
#[cfg(target_os = "macos")]
pub(crate) use macos::forget_old_updater;
use serde_json::{json, Value};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
#[cfg(not(windows))]
use std::{fs::OpenOptions, io::Write};
use system::{ensure_service, loaded, stop_service};
#[cfg(windows)]
use windows as system;

#[cfg(not(windows))]
const WEB_LABEL: &str = "com.bezrabotnyi.bezvpn-web";
#[cfg(not(windows))]
const TRAY_LABEL: &str = "com.bezrabotnyi.bezvpn-tray";
#[cfg(not(windows))]
const UPDATE_LABEL: &str = "com.bezrabotnyi.bezvpn-auto-update";
// On Windows these only name the files of our own list of processes, and the
// next version finds what the previous one has started by the same name.
#[cfg(windows)]
const WEB_LABEL: &str = "com.bezrabotnyi.bez-web";
#[cfg(windows)]
const TRAY_LABEL: &str = "com.bezrabotnyi.bez-tray";
#[cfg(windows)]
const UPDATE_LABEL: &str = "com.bezrabotnyi.bez-auto-update";
pub fn supports(args: &[String]) -> bool {
    // The application replaces the programs, and the person opens the page.
    #[cfg(target_os = "android")]
    if !android::knows(args) {
        return false;
    }
    matches!(
        args.first().map(String::as_str),
        Some("runtime" | "web" | "tray" | "upgrade" | "auto-update" | "setup-privileges")
    ) || args.first().is_some_and(|word| {
        word == "setup"
            || word
                == if cfg!(target_os = "macos") {
                    "open-application"
                } else {
                    "remove"
                }
    }) || system::opened_as_application(args)
}
#[cfg(unix)]
fn home() -> Result<PathBuf> {
    Ok(std::env::var_os("HOME")
        .ok_or("user home is missing")?
        .into())
}
pub fn runtime_root() -> Result<PathBuf> {
    if let Some(value) = std::env::var_os("BEZ_RUNTIME_ROOT") {
        return Ok(value.into());
    }
    #[cfg(windows)]
    {
        Ok(native_cli::state_dir()?.join("runtime"))
    }
    #[cfg(not(windows))]
    {
        Ok(home()?.join(if cfg!(target_os = "macos") {
            ".local/lib/bez-rust"
        } else {
            ".local/lib/bezvpn"
        }))
    }
}
fn stop_latch() -> Result<()> {
    native_cli::check_stop()
}
pub fn execute(args: &[String]) -> Result<String> {
    let p = args.iter().map(String::as_str).collect::<Vec<_>>();
    // Install/recover already hold this operation lock through their native
    // consumer transaction. Direct GUI commands must use the same exclusion.
    #[cfg(not(windows))]
    let gui_lock = if gui_service_mutation(&p) {
        Some(native_cli::desktop_operation_lock()?)
    } else {
        None
    };
    match p.as_slice(){
        ["runtime","identity"]|["runtime","identity","--json"]=>Ok(format!("{}\n",json!({
            "schema":"bez.runtime.identity.v1","version":env!("BEZ_RELEASE_VERSION"),
            "sourceCommit":env!("BEZ_SOURCE_COMMIT"),"platform":runtime_update::host_platform()?,
            "engine":"rust"
        }))),
        ["runtime","verify"]=>Ok(format!("{}\n",serde_json::to_string_pretty(&runtime_update::current_manifest(&runtime_root()?)?)?)),
        ["runtime","verify",directory]=>Ok(format!("{}\n",serde_json::to_string_pretty(&runtime_update::verify_bundle(Path::new(directory))?)?)),
        ["runtime","install",directory,"--expected",expected]=>{
            stop_latch()?;
            install(Path::new(directory),if *expected=="none"{None}else{Some(*expected)},&[])
        }
        ["runtime","bootstrap",directory]=>bootstrap(Path::new(directory)),
        #[cfg(windows)]
        ["runtime","bootstrap",directory,"--no-desktop"]=>windows::bootstrap(Path::new(directory),false),
        ["runtime","recover"]=>{
            let recovered=recover_runtime()?;
            Ok(format!("{}\n",json!({"recovered":recovered})))
        }
        ["runtime","start"]=>{
            ensure_service(WEB_LABEL,true)?;wait_web(None,Duration::from_secs(15))?;
            if system::WITH_TRAY{ensure_service(TRAY_LABEL,true)?;}
            #[cfg(windows)] native_cli::resume_requested_connection()?;
            #[cfg(windows)] if let Err(error)=windows::keep_registered(){eprintln!("{error}");}
            ensure_service(UPDATE_LABEL,false)?;
            Ok("BezVPN: desktop services started\n".into())
        }
        ["runtime","stop"]=>{
            for label in [UPDATE_LABEL,TRAY_LABEL,WEB_LABEL]{stop_service(label)?;}
            Ok("BezVPN: desktop services stopped\n".into())
        }
        // Nothing stays in memory, and the network is as it was without BezVPN.
        ["runtime","quit"]=>{
            native_cli::quit()?;
            stop_desktop()?;
            Ok("BezVPN: всё остановлено. Открыть снова: bezvpn web\n".into())
        }
        #[cfg(windows)]
        ["auto-update","watch"]=>windows::watch_updates(),
        #[cfg(target_os = "macos")]
        []=>macos::application(),
        #[cfg(target_os = "macos")]
        ["open-application"]=>macos::open_application(),
        ["setup",words @ ..]=>setup::setup(words),
        #[cfg(target_os = "linux")]
        ["remove"]=>linux::remove(false),
        #[cfg(target_os = "linux")]
        ["remove","--settings"]=>linux::remove(true),
        #[cfg(windows)]
        ["remove"]=>windows::remove(false),
        #[cfg(windows)]
        ["remove","--settings"]=>windows::remove(true),
        ["setup-privileges"]=>system::authorize_components(),
        // The icon of the application, the shortcut and the command are one way in.
        ["web"]=>{
            ensure_service(WEB_LABEL,true)?;
            wait_web(None,Duration::from_secs(12))?;
            // Without its icon the page still works.
            if system::WITH_TRAY{if let Err(error)=ensure_service(TRAY_LABEL,true){eprintln!("{error}");}}
            #[cfg(windows)] if let Err(error)=windows::keep_registered(){eprintln!("{error}");}
            system::open_dashboard("")?;
            #[cfg(not(windows))] drop(gui_lock);
            native_cli::resume_after_quit()?;
            Ok("BezVPN: http://127.0.0.1:28110/\n".into())
        }
        ["tray"]|["tray","start"]=>{
            ensure_service(WEB_LABEL,true)?;wait_web(None,Duration::from_secs(12))?;
            ensure_service(TRAY_LABEL,true)?;#[cfg(windows)] if let Err(error)=windows::keep_registered(){eprintln!("{error}");}
            Ok("BezVPN: значок в строке меню включён\n".into())
        }
        ["tray","stop"]=>{
            stop_service(TRAY_LABEL)?;
            Ok("BezVPN: значок скрыт; подключение сохранено\n".into())
        }
        ["tray","status"]=>{
            Ok(checked(&stable_binary("bez-tray")?.to_string_lossy(),&["--inspect"],None,5)?)
        }
        ["upgrade"]=>upgrade(),
        ["auto-update"]|["auto-update","status"]=>Ok(format!("{}\n",update_status()?)),
        ["auto-update","on"]=>{
            stop_latch()?;
            write_private(&native_cli::state_dir()?.join("auto-update"),b"enabled=1\n")?;
            ensure_service(UPDATE_LABEL,false)?;
            Ok("BezVPN: автообновление полного клиента включено; проверка каждые 15 минут\n".into())
        }
        ["auto-update","off"]=>{
            write_private(&native_cli::state_dir()?.join("auto-update"),b"enabled=0\n")?;
            Ok("BezVPN: автообновление выключено; ручное обновление доступно\n".into())
        }
        ["auto-update","check"]=>check_update(),
        ["auto-update","now"]=>{
            stop_latch()?;
            write_private(&native_cli::state_dir()?.join("auto-update-request"),b"requested\n")?;
            save_update("queued",None,None)?;
            ensure_service(UPDATE_LABEL,false)?;
            system::kick_update()?;
            Ok("BezVPN: обновление полного клиента запущено\n".into())
        }
        ["auto-update","reconcile"]=>{
            if update_enabled()?||native_cli::state_dir()?.join("auto-update-request").exists(){ensure_service(UPDATE_LABEL,false)?;}
            Ok(String::new())
        }
        ["auto-update","run"]=>{
            let request=native_cli::state_dir()?.join("auto-update-request");
            if !request.exists()&&!update_enabled()?{return Ok(String::new());}
            // Policy and binary releases are independent. Use the normal desktop lock.
            if native_cli::set_up() {
                if let Err(error) = native_cli::execute(&["policy-sync".into()]) {
                    eprintln!("BezVPN: policy refresh failed: {error}");
                }
            }
            complete_scheduled_update(&request, upgrade())
        }
        ["runtime"|"web"|"tray"|"upgrade"|"auto-update"|"remove",..]=>Err(native_cli::reference::WRONG_WORDS.into()),
        _=>Err("usage: bezvpn runtime identity|verify [DIR]|install DIR --expected COMMIT|recover; bezvpn tray start|stop|status; bezvpn auto-update on|off|status|check|now".into())
    }
}
fn complete_scheduled_update(request: &Path, result: Result<String>) -> Result<String> {
    match result {
        Err(error) if error.is::<native_cli::RuntimeBusy>() => {
            Ok("BezVPN: обновление отложено, выполняется другая операция\n".into())
        }
        Ok(done) => {
            // An explicit request stays queued until the update actually runs.
            match fs::remove_file(request) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
            Ok(done)
        }
        Err(error) => Err(error),
    }
}

/// The icon goes last: this command may have been started from it.
fn stop_desktop() -> Result<()> {
    #[cfg(not(windows))]
    let _lock = native_cli::desktop_operation_lock()?;
    for label in [UPDATE_LABEL, WEB_LABEL] {
        stop_service(label)?;
    }
    if system::WITH_TRAY {
        stop_service(TRAY_LABEL)?;
    }
    Ok(())
}
#[cfg(not(windows))]
fn gui_service_mutation(parts: &[&str]) -> bool {
    matches!(
        parts,
        ["runtime", "start" | "stop"] | ["web"] | ["tray"] | ["tray", "start" | "stop"]
    )
}
mod root_parts;
pub(crate) use root_parts::*;
fn checked(program: &str, args: &[&str], input: Option<&[u8]>, seconds: u64) -> Result<String> {
    let r = native_cli::run(Path::new(program), args, input, seconds)?;
    if r.status != 0 {
        return Err(format!(
            "native component failed ({}): {}",
            r.status,
            r.stderr.chars().take(400).collect::<String>()
        )
        .into());
    }
    Ok(r.stdout)
}
#[cfg(unix)]
fn uid() -> Result<String> {
    Ok(checked("/usr/bin/id", &["-u"], None, 3)?.trim().to_owned())
}
pub(crate) fn browser_host_binary() -> Result<PathBuf> {
    let root = runtime_root()?;
    if runtime_update::current_directory(&root)?.is_none() {
        return Err("install the stable BezVPN runtime before browser registration".into());
    }
    // The folder of the programs changes with every version on Windows.
    #[cfg(windows)]
    let binary = system::command_launcher()?;
    #[cfg(not(windows))]
    let binary = stable_binary("bez")?;
    let metadata = fs::metadata(&binary)?;
    if !metadata.is_file() {
        return Err("installed browser host is not a regular executable".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o111 == 0 {
            return Err("installed browser host is not executable".into());
        }
    }
    Ok(binary)
}
fn stable_binary(name: &str) -> Result<PathBuf> {
    if !runtime_update::REQUIRED_FILES.contains(&name) {
        return Err("invalid runtime component".into());
    }
    let root = runtime_root()?;
    if let Some(directory) = runtime_update::current_directory(&root)? {
        let program = runtime_update::artifact_path(&directory, name);
        #[cfg(windows)]
        return Ok(program);
        // The same file by a path that stays when the version changes.
        #[cfg(not(windows))]
        return Ok(root
            .join("current")
            .join(program.file_name().ok_or("a program has no name")?));
    }
    let executable = std::env::current_exe()?;
    let directory = executable
        .parent()
        .ok_or("native executable has no directory")?;
    let path = runtime_update::artifact_path(directory, name);
    if !path.is_file() {
        return Err(format!("native runtime component is missing: {name}").into());
    }
    Ok(path)
}
fn reload_service(label: &str) -> Result<()> {
    stop_service(label)?;
    // launchd binds an ad-hoc executable's code requirement at registration.
    // Re-register the immutable replacement; kickstart alone can retain the old binding.
    ensure_service(label, true)
}
fn reload_loaded_services() -> Result<()> {
    for label in [WEB_LABEL, TRAY_LABEL] {
        if loaded(label)? {
            reload_service(label)?;
        }
    }
    Ok(())
}
fn recover_runtime() -> Result<bool> {
    let mut consumers = native_cli::capture_runtime_consumers()?;
    // The programs and the engine of one version stay or go together.
    if runtime_update::last_activation_stands(&runtime_root()?) {
        engine_files::finish(&engine_folder()?)?;
    } else if engine_files::undo(&engine_folder()?)? {
        native_cli::reload_runtime_consumers(&mut consumers)?;
    }
    Ok(runtime_update::recover_interrupted_with(
        &runtime_root()?,
        || {
            (|| -> Result<()> {
                native_cli::reload_runtime_consumers(&mut consumers)?;
                reload_loaded_services()
            })()
            .map_err(|error| error.to_string())
        },
    )?)
}
fn recover_pending_runtime() -> Result<()> {
    recover_runtime()?;
    Ok(())
}
const WEB_STATE_REQUEST_TIMEOUT: Duration = Duration::from_secs(8);
fn api_state_at(url: &str, timeout: Duration) -> Result<Value> {
    let milliseconds = timeout.min(WEB_STATE_REQUEST_TIMEOUT).as_millis() as u64;
    if milliseconds == 0 {
        return Err("native Web API request budget is exhausted".into());
    }
    let request_timeout = format!("{}.{:03}", milliseconds / 1000, milliseconds % 1000);
    let connect_millis = milliseconds.min(1000);
    let connect_timeout = format!("{}.{:03}", connect_millis / 1000, connect_millis % 1000);
    let args = [
        "-q",
        "--noproxy",
        "*",
        "--fail",
        "--silent",
        "--show-error",
        "--connect-timeout",
        &connect_timeout,
        "--max-time",
        &request_timeout,
        url,
    ];
    #[cfg(windows)]
    let out = checked("/usr/bin/curl", &args, None, milliseconds.div_ceil(1000))?;
    #[cfg(not(windows))]
    let out = {
        let mut localized = vec!["LC_ALL=C", "/usr/bin/curl"];
        localized.extend(args);
        checked(
            "/usr/bin/env",
            &localized,
            None,
            milliseconds.div_ceil(1000),
        )?
    };
    Ok(serde_json::from_str(&out)?)
}
fn api_state(timeout: Duration) -> Result<Value> {
    api_state_at("http://127.0.0.1:28110/api/v1/state", timeout)
}
fn tray_renderer() -> &'static str {
    if cfg!(windows) {
        "rust-win32"
    } else {
        "rust-appkit"
    }
}
fn validate_tray_receipt(output: &str, started: u64) -> Result<()> {
    let receipt: Value = serde_json::from_str(output)?;
    if receipt["statusItemVisible"] != true {
        return Err("tray status item is not visible".into());
    }
    if cfg!(windows) {
        if receipt["nativeIconRegistered"] != true {
            return Err("Windows notification icon is not registered".into());
        }
    } else if receipt["buttonWindowVisible"] != true {
        return Err("tray button window is not visible".into());
    }
    if receipt["observedAtMs"]
        .as_u64()
        .is_none_or(|observed| observed < started)
    {
        return Err("tray receipt predates the native restart".into());
    }
    if receipt["renderer"] != tray_renderer() {
        return Err("tray renderer does not match the native platform".into());
    }
    if receipt["apiConnected"] != true {
        return Err("tray cannot read the native Web API".into());
    }
    Ok(())
}
/// How long a new page or tray may take to start before the installation is
/// taken back. The first start on a slow computer takes over ten seconds, and a
/// wait that is too short leaves a person without BezVPN at all.
const SERVICE_START: Duration = Duration::from_secs(45);
fn wait_native_tray(
    started: u64,
    timeout: Duration,
    interval: Duration,
    mut inspect: impl FnMut() -> Result<String>,
) -> Result<()> {
    let until = Instant::now() + timeout;
    loop {
        let reason = match inspect().and_then(|output| validate_tray_receipt(&output, started)) {
            Ok(()) => return Ok(()),
            Err(error) => error.to_string(),
        };
        let remaining = until.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(format!("native tray did not become visible: {reason}").into());
        }
        std::thread::sleep(interval.min(remaining));
    }
}

fn validate_web_state(state: &Value, commit: Option<&str>) -> Result<()> {
    if state["schema"] != "bez.desktop.state.v1" {
        return Err("native Web API returned an unexpected schema".into());
    }
    if state["runtimeEngine"] != "rust" {
        return Err("native Web API runtime engine is not Rust".into());
    }
    if let Some(expected) = commit {
        if state["sourceCommit"] != expected {
            return Err(format!(
                "native Web API source revision mismatch: expected {expected}, observed {}",
                state["sourceCommit"].as_str().unwrap_or("unknown")
            )
            .into());
        }
    }
    Ok(())
}
fn wait_web_with(
    commit: Option<&str>,
    timeout: Duration,
    interval: Duration,
    mut poll: impl FnMut(Duration) -> Result<Value>,
) -> Result<()> {
    let until = Instant::now() + timeout;
    let mut reason = "readiness deadline expired before a complete response".to_owned();
    loop {
        let remaining = until.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(format!(
                "native Web API did not accept the installed source revision: {reason}"
            )
            .into());
        }
        match poll(remaining.min(WEB_STATE_REQUEST_TIMEOUT))
            .and_then(|state| validate_web_state(&state, commit))
        {
            Ok(()) if Instant::now() <= until => return Ok(()),
            Ok(()) => {
                reason = "native Web API response arrived after the readiness deadline".into()
            }
            Err(error) => reason = error.to_string(),
        }
        std::thread::sleep(interval.min(until.saturating_duration_since(Instant::now())));
    }
}
fn wait_web(commit: Option<&str>, timeout: Duration) -> Result<()> {
    wait_web_with(commit, timeout, Duration::from_millis(150), api_state)
}
fn verify_identity(directory: &Path, manifest: &Manifest) -> Result<()> {
    let output = checked(
        &runtime_update::artifact_path(directory, "bez").to_string_lossy(),
        &["runtime", "identity", "--json"],
        None,
        5,
    )?;
    let identity: Value = serde_json::from_str(&output)?;
    if identity["sourceCommit"] != manifest.source_commit
        || identity["version"] != manifest.version
        || identity["platform"] != manifest.platform
    {
        return Err("native executable build identity differs from manifest".into());
    }
    Ok(())
}
/// `engine` names the files of the engine that come with this version.
fn install(directory: &Path, expected: Option<&str>, engine: &[String]) -> Result<String> {
    install_with_start(directory, expected, false, engine)
}
fn engine_folder() -> Result<PathBuf> {
    Ok(native_cli::state_dir()?.join("bin"))
}
/// The current release, when it is another build of the very revision being
/// installed and still passes every check the new build would. Installing then
/// keeps that release instead of replacing it in place: its slot is in use, and
/// the two builds are the same revision with the same root programs.
fn same_revision_release<F>(
    package: &Manifest,
    current: Option<(PathBuf, Manifest)>,
    accepted: F,
) -> Option<PathBuf>
where
    F: Fn(&Path, &Manifest) -> bool,
{
    current
        .filter(|(dir, release)| {
            matches!(package.platform.as_str(), "macos-arm64" | "macos-x64")
                && release.source_commit == package.source_commit
                && release.platform == package.platform
                && release != package
                && accepted(dir, release)
        })
        .map(|(dir, _)| dir)
}
/// A slot about to be replaced is in use when a native consumer still runs
/// from it, even after the pointer moved away (an interrupted rollback).
/// Replacing it would change what that job runs without restarting it.
fn slot_held_by_other_build(
    program: Option<&Path>,
    slot: &Path,
    held: Option<&Manifest>,
    manifest: &Manifest,
) -> bool {
    program.is_some_and(|program| program.starts_with(slot))
        && held.is_some_and(|held| held != manifest)
}
fn install_with_start(
    directory: &Path,
    expected: Option<&str>,
    start_services: bool,
    engine: &[String],
) -> Result<String> {
    let new_engine = directory.join(signed_update::NEW_ENGINE);
    native_cli::check_account()?;
    let package = runtime_update::verify_bundle(directory)?;
    verify_identity(directory, &package)?;
    verify_privileged_runtime(&package, directory)?;
    let current = runtime_update::current_directory(&runtime_root()?)?
        .and_then(|dir| runtime_update::verify_bundle(&dir).ok().map(|m| (dir, m)));
    let kept = same_revision_release(&package, current, |dir, release| {
        verify_identity(dir, release).is_ok() && verify_privileged_runtime(release, dir).is_ok()
    });
    let directory = kept.as_deref().unwrap_or(directory);
    let manifest = runtime_update::verify_bundle(directory)?;
    let mut consumers = native_cli::capture_runtime_consumers()?;
    {
        let root = runtime_root()?;
        let slot = root.join(runtime_update::release_slot(&manifest));
        let held = slot
            .exists()
            .then(|| runtime_update::verify_bundle(&slot).ok())
            .flatten();
        if slot_held_by_other_build(
            consumers.native_program().as_deref(),
            &slot,
            held.as_ref(),
            &manifest,
        ) {
            return Err("native Xray still runs another build of this revision from its slot; reconnect or repair BezVPN before installing".into());
        }
    }
    let mut backups = system::capture()?;
    let web_was_loaded = backups[0].loaded || start_services;
    let tray_was_loaded = backups[1].loaded || (start_services && system::WITH_TRAY);
    let mut consumers_touched = false;
    let result = runtime_update::install_bundle(&runtime_root()?, directory, expected, |path| {
        (|| -> Result<()> {
            verify_identity(path, &manifest)?;
            consumers_touched = true;
            if !engine.is_empty() {
                engine_files::replace(&engine_folder()?, &new_engine, engine)?;
            }
            native_cli::reload_runtime_consumers(&mut consumers)?;
            if web_was_loaded {
                system::reload(&mut backups, WEB_LABEL)?;
                wait_web(Some(&manifest.source_commit), SERVICE_START)?;
            }
            if tray_was_loaded {
                let started = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis() as u64;
                system::reload(&mut backups, TRAY_LABEL)?;
                wait_native_tray(started, SERVICE_START, Duration::from_millis(150), || {
                    checked(
                        &runtime_update::artifact_path(path, "bez-tray").to_string_lossy(),
                        &["--inspect"],
                        None,
                        3,
                    )
                })?;
            }
            if start_services {
                #[cfg(windows)]
                let output = windows::launcher_identity()?;
                #[cfg(not(windows))]
                let output = checked(
                    &home()?
                        .join(".local/bin")
                        .join(system::LAUNCHER)
                        .to_string_lossy(),
                    &["runtime", "identity"],
                    None,
                    5,
                )?;
                let identity: Value = serde_json::from_str(&output)?;
                if identity["sourceCommit"] != manifest.source_commit {
                    return Err("public CLI did not adopt native runtime".into());
                }
            }
            Ok(())
        })()
        .map_err(|e| e.to_string())
    });
    match result {
        Ok(receipt) => {
            engine_files::finish(&engine_folder()?)?;
            Ok(format!("{}\n", serde_json::to_string(&receipt)?))
        }
        Err(error) => {
            // A rejected compare-and-swap never touched consumers. Preserve any
            // concurrently accepted release instead of replaying stale plists.
            if !consumers_touched {
                return Err(error.into());
            }
            // Pointer rollback happens under the store's lock; reload exactly the
            // restored pair so long-lived consumers return with it.
            let mut failures = vec![error];
            if let Err(restore) = engine_folder().and_then(|bin| engine_files::undo(&bin)) {
                failures.push(format!("restored engine failed: {restore}"));
            }
            if let Err(restore) = native_cli::restore_runtime_consumers(&mut consumers) {
                failures.push(format!("restored proxy restart failed: {restore}"));
            }
            // Restore the previous UI even if a STOP or native consumer failure
            // prevents restarting the core. Never leave the candidate API alive
            // merely because an earlier rollback step reported an error.
            if let Err(restore) = system::restore(&backups) {
                failures.push(format!("restored service restart failed: {restore}"));
            }
            Err(failures.join("; ").into())
        }
    }
}
#[cfg(unix)]
fn bootstrap(directory: &Path) -> Result<String> {
    use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
    stop_latch()?;
    native_cli::check_account()?;
    let manifest = runtime_update::verify_bundle(directory)?;
    verify_identity(directory, &manifest)?;
    verify_privileged_runtime(&manifest, directory)?;
    let root = runtime_root()?;
    let prior = runtime_update::current_manifest(&root)?;
    let expected = prior.as_ref().map(|m| m.source_commit.as_str());
    let launcher = home()?.join(".local/bin").join(system::LAUNCHER);
    fs::create_dir_all(launcher.parent().ok_or("launcher parent absent")?)?;
    let current_uid: u32 = uid()?.parse()?;
    let old_meta = fs::symlink_metadata(&launcher).ok();
    if let Some(meta) = &old_meta {
        if meta.uid() != current_uid
            || (!meta.file_type().is_file() && !meta.file_type().is_symlink())
        {
            return Err("native launcher is not owned by the desktop user".into());
        }
    }
    let old_link = fs::read_link(&launcher).ok();
    let old_bytes = if old_link.is_none() && launcher.exists() {
        Some(read_small(&launcher, 32 * 1024 * 1024)?)
    } else {
        None
    };
    let backup = root.join("backups").join(format!(
        "bootstrap-{}-{}",
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
        std::process::id()
    ));
    fs::create_dir_all(&backup)?;
    fs::set_permissions(&backup, fs::Permissions::from_mode(0o700))?;
    if let Some(bytes) = &old_bytes {
        write_private(&backup.join("launcher-before"), bytes)?;
    }
    write_private(
        &backup.join("launcher.json"),
        &serde_json::to_vec(&json!({
            "path":launcher,"link":old_link,"mode":old_meta.as_ref().map(|m|m.mode()&0o777)
        }))?,
    )?;
    for old in system::capture()? {
        if let Some(bytes) = old.bytes {
            write_private(&backup.join(format!("{}.plist", old.label)), &bytes)?;
        }
    }
    // This symlink is staged before the transaction. Once current changes, CLI,
    // API and tray all resolve the same immutable directory. Acceptance checks
    // the real public launcher before the transaction can be committed.
    let program = runtime_update::artifact_path(directory, "bez");
    let target = root
        .join("current")
        .join(program.file_name().ok_or("a program has no name")?);
    let temporary = launcher
        .parent()
        .unwrap()
        .join(format!(".bez-native-{}", std::process::id()));
    symlink(&target, &temporary)?;
    if let Err(error) = fs::rename(&temporary, &launcher) {
        let _ = fs::remove_file(temporary);
        return Err(error.into());
    }
    let result = install_with_start(directory, expected, true, &[]);
    if let Err(error) = result {
        if fs::read_link(&launcher).ok().as_ref() != Some(&target) {
            return Err(format!("{error}; launcher changed concurrently and was preserved").into());
        }
        if let Some(link) = old_link {
            let staged = launcher
                .parent()
                .unwrap()
                .join(format!(".bez-restore-{}", std::process::id()));
            symlink(link, &staged)?;
            fs::rename(staged, &launcher)?;
        } else if let Some(bytes) = old_bytes {
            fs::remove_file(&launcher)?;
            write_private(&launcher, &bytes)?;
            fs::set_permissions(
                &launcher,
                fs::Permissions::from_mode(old_meta.map_or(0o700, |m| m.mode() & 0o777)),
            )?;
        } else {
            fs::remove_file(&launcher)?;
        }
        return Err(error);
    }
    Ok(result? + &system::after_first_start()?)
}
#[cfg(windows)]
fn bootstrap(directory: &Path) -> Result<String> {
    windows::bootstrap(directory, true)
}

#[cfg(not(windows))]
fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path.parent().ok_or("missing native state parent")?;
    fs::create_dir_all(parent)?;
    if path
        .symlink_metadata()
        .is_ok_and(|m| !m.file_type().is_file())
    {
        return Err("native state destination must be regular".into());
    }
    let temp = parent.join(format!(
        ".native-{}-{}.tmp",
        std::process::id(),
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
    ));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let result = (|| -> Result<()> {
        let mut file = options.open(&temp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&temp, path)?;
        bez_platform::runtime_update::sync_directory(parent)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(temp);
    }
    result
}
#[cfg(windows)]
fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    Ok(bez_platform::adapters::windows_native::atomic_write(
        path, bytes,
    )?)
}
fn read_small(path: &Path, max: u64) -> Result<Vec<u8>> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.file_type().is_file() || meta.len() > max {
        return Err("native update state is not a bounded regular file".into());
    }
    let mut bytes = Vec::new();
    File::open(path)?.take(max + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max {
        return Err("native update state grew beyond bound".into());
    }
    Ok(bytes)
}
mod updates;
pub use updates::*;
#[cfg(test)]
mod tests;

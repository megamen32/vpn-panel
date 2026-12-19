//! Per-user Windows desktop lifecycle. Policy and update transactions stay shared.
use super::*;
use bez_platform::adapters::windows_native as os;

pub(super) fn updater_migration_status() -> Result<String> {
    use super::legacy_updater::{migration, Evidence};
    use os::UpdaterJobReadback;
    let root = native_cli::state_dir()?;
    let observation = match runtime_update::current_directory(&runtime_root()?) {
        Ok(Some(slot)) => {
            match os::inspect_installed_updater(&root, &runtime_update::artifact_path(&slot, "bez"))
            {
                Ok(UpdaterJobReadback::Absent) => Evidence::NoOwnedProcess,
                Ok(UpdaterJobReadback::Current) => Evidence::CurrentOwnedProcess,
                Ok(UpdaterJobReadback::DifferentOwned) => Evidence::DifferentOwnedProcess,
                Ok(UpdaterJobReadback::Unverified) | Err(_) => Evidence::Unverified,
            }
        }
        _ => Evidence::Unverified,
    };
    let outcome = migration(observation);
    Ok(format!(
        "{}\n",
        json!({
            "schema": "bez.windows.updater-migration.v1",
            "state": outcome.state,
            "requiresOperatorConsent": outcome.requires_consent,
            "requiresUpdaterIdle": outcome.requires_consent,
            "operatorCommands": outcome.operator_commands,
            "notice": outcome.requires_consent.then_some(
                "Wait for any active update to finish. With operator approval only, stop the owned desktop services and start again from the installed launcher."
            ),
        })
    ))
}

pub(super) fn service_loaded(label: &str) -> Result<bool> {
    Ok(os::job_running(&native_cli::state_dir()?, label)?.is_some())
}
pub(super) fn stop_service(label: &str) -> Result<()> {
    Ok(os::stop_job(&native_cli::state_dir()?, label)?)
}
fn managed_job_mismatch_label(label: &str) -> &'static str {
    match label {
        WEB_LABEL => "web",
        TRAY_LABEL => "tray",
        UPDATE_LABEL => "updater",
        _ => "unknown",
    }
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
    let started = if label == UPDATE_LABEL
        && runtime_update::current_directory(&runtime_root()?)?.is_some()
    {
        os::start_installed_updater(&root, &runtime_root()?, &environment)
    } else {
        os::start_job(
            &root,
            label,
            &stable_binary(binary)?,
            &args.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
            &environment,
        )
    };
    started.map_err(|error| {
        if error == "managed job still runs another release" {
            format!(
                "managed-job release mismatch: {}",
                managed_job_mismatch_label(label)
            )
        } else {
            error
        }
    })?;
    Ok(())
}
pub(super) fn capture_services() -> Result<Vec<ServiceBackup>> {
    [WEB_LABEL, TRAY_LABEL]
        .into_iter()
        .map(|label| {
            Ok(ServiceBackup {
                label,
                bytes: None,
                loaded: service_loaded(label)?,
                disabled: false,
            })
        })
        .collect()
}
pub(super) fn restore_services(backups: &[ServiceBackup]) -> Result<()> {
    for old in backups {
        stop_service(old.label)?;
        if old.loaded {
            ensure_service(old.label, true)?;
        }
    }
    Ok(())
}
pub(super) fn open_dashboard() -> Result<()> {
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
    let url = "http://127.0.0.1:28110/\0"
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
        return Err("Windows could not open the Bez dashboard".into());
    }
    Ok(())
}
fn powershell() -> Result<PathBuf> {
    Ok(os::system_executable("cmd.exe")?
        .parent()
        .ok_or("Windows system directory absent")?
        .join("WindowsPowerShell")
        .join("v1.0")
        .join("powershell.exe"))
}
fn quote_ps(value: &Path) -> String {
    value.to_string_lossy().replace('\'', "''")
}
pub(super) fn launcher() -> Result<PathBuf> {
    Ok(native_cli::state_dir()?.join("bin").join("bez.ps1"))
}
fn launcher_source(root: &Path, runtime: &Path) -> Vec<u8> {
    let body = format!(
        r#"$ErrorActionPreference='Stop'
$Root='{}'
$Runtime='{}'
$Pointer=Join-Path $Runtime 'current.json'
if((Get-Item -LiteralPath $Pointer).Attributes -band [IO.FileAttributes]::ReparsePoint){{throw 'Invalid native runtime pointer'}}
$Current=[IO.File]::ReadAllText($Pointer)|ConvertFrom-Json
if($Current.schema -cne 'bez.runtime.pointer.v1' -or [string]$Current.target -cnotmatch '^releases[\\/][0-9a-f]{{40}}-windows-(x64|arm64)$'){{throw 'Invalid native runtime pointer'}}
$Binary=Join-Path (Join-Path $Runtime $Current.target) 'bez.exe'
$env:BEZ_DESKTOP_STATE_DIR=$Root
$env:BEZ_XRAY_CONFIG=Join-Path $Root 'config.json'
$env:BEZ_RUNTIME_ROOT=$Runtime
& $Binary @args
exit $LASTEXITCODE
"#,
        quote_ps(root),
        quote_ps(runtime)
    );
    // Windows PowerShell 5 decodes a BOM-less script as the legacy ANSI code
    // page. Preserve non-ASCII Windows user profiles with explicit UTF-8 BOM.
    let mut bytes = vec![0xef, 0xbb, 0xbf];
    bytes.extend_from_slice(body.as_bytes());
    bytes
}
pub(super) fn launcher_identity() -> Result<String> {
    checked(
        &powershell()?.to_string_lossy(),
        &[
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            &launcher()?.to_string_lossy(),
            "runtime",
            "identity",
            "--json",
        ],
        None,
        10,
    )
}
fn register_startup() -> Result<()> {
    let command = format!(
        "\"{}\" -NoLogo -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File \"{}\" runtime start",
        powershell()?.display(),
        launcher()?.display()
    );
    checked(
        &os::system_executable("reg.exe")?.to_string_lossy(),
        &[
            "add",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
            "/v",
            "Bez",
            "/t",
            "REG_SZ",
            "/d",
            &command,
            "/f",
        ],
        None,
        10,
    )?;
    let root = native_cli::state_dir()?;
    let script = format!(
        r#"$ErrorActionPreference='Stop'
$Bin='{}'
$Programs=[Environment]::GetFolderPath([Environment+SpecialFolder]::Programs)
$Directory=Join-Path $Programs 'Bez'
[void][IO.Directory]::CreateDirectory($Directory)
Initialize-BezShellLink
$Target=[IO.Path]::GetFullPath('{}')
$Launcher=[IO.Path]::GetFullPath('{}')
$Arguments='-NoLogo -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File "{{0}}" web' -f $Launcher
[BezShellLink]::Save((Join-Path $Directory 'Bez.lnk'),$Target,$Arguments,[IO.Path]::GetFullPath('{}'))
$Existing=[Environment]::GetEnvironmentVariable('Path','User')
$Rest=@($Existing -split ';'|Where-Object {{$_ -and $_.TrimEnd('\') -ine $Bin.TrimEnd('\')}})
[Environment]::SetEnvironmentVariable('Path',(@($Bin)+$Rest -join ';'),'User')
"#,
        quote_ps(&root.join("bin")),
        quote_ps(&powershell()?),
        quote_ps(&launcher()?),
        quote_ps(&root)
    );
    // A BOM-bearing file preserves Unicode profiles even with PowerShell 5's
    // legacy console input codepage. No credential is embedded in this helper.
    let registration = root.join(".desktop-registration.ps1");
    let mut bytes = vec![0xef, 0xbb, 0xbf];
    bytes.extend_from_slice(include_bytes!("windows-shortcut.ps1"));
    bytes.push(b'\n');
    bytes.extend_from_slice(script.as_bytes());
    write_private(&registration, &bytes)?;
    let registered = checked(
        &powershell()?.to_string_lossy(),
        &[
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            &registration.to_string_lossy(),
        ],
        None,
        15,
    );
    let _ = fs::remove_file(registration);
    registered?;
    Ok(())
}
pub(super) fn bootstrap(directory: &Path, start_desktop: bool) -> Result<String> {
    platform_required()?;
    stop_latch()?;
    native_cli::client_configuration()?;
    let manifest = runtime_update::verify_bundle(directory)?;
    verify_identity(directory, &manifest)?;
    let root = native_cli::state_dir()?;
    os::secure_directory(&root)?;
    let runtime = runtime_root()?;
    let previous = runtime_update::current_manifest(&runtime)?;
    let launcher = launcher()?;
    os::secure_directory(launcher.parent().ok_or("launcher directory absent")?)?;
    let old = if launcher.exists() {
        Some(read_small(&launcher, 64 * 1024)?)
    } else {
        None
    };
    let bytes = launcher_source(&root, &runtime);
    write_private(&launcher, &bytes)?;
    let result = install_with_start(
        directory,
        previous.as_ref().map(|m| m.source_commit.as_str()),
        start_desktop,
    );
    if let Err(error) = result {
        if fs::read(&launcher).ok().as_deref() != Some(bytes.as_slice()) {
            return Err(format!("{error}; concurrently changed launcher preserved").into());
        }
        if let Some(old) = old {
            write_private(&launcher, &old)?;
        } else {
            fs::remove_file(&launcher)?;
        }
        return Err(error);
    }
    let command = r#"@"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0bez.ps1" %*
"#;
    write_private(&root.join("bin/bez.cmd"), command.as_bytes())?;
    if start_desktop {
        register_startup()?;
    }
    result
}
#[cfg(feature = "fresh-updater-disposable-test")]
pub(super) fn disposable_interrupt_activation(directory: &Path, expected: &str) -> Result<String> {
    let root = native_cli::state_dir()?;
    let runtime = runtime_root()?;
    os::verify_disposable_updater_root(&root, &runtime)?;
    let source = directory.canonicalize()?;
    let actor = std::env::current_exe()?.canonicalize()?;
    let runner_temp = PathBuf::from(std::env::var_os("RUNNER_TEMP").ok_or("missing hosted runner scratch")?)
        .canonicalize()?;
    let bundle_parent = source.parent().ok_or("missing debug bundle scratch")?;
    let scope = bundle_parent.file_name().and_then(|n| n.to_str())
        .and_then(|n| n.strip_prefix("fresh-updater-ab-"))
        .ok_or("unexpected debug bundle scratch")?;
    if source.file_name().and_then(|n| n.to_str()) != Some("B")
        || bundle_parent.parent() != Some(runner_temp.as_path())
        || scope.len() != 32
        || !scope.bytes().all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
        || runtime_update::artifact_path(&source, "bez").canonicalize()? != actor
    {
        return Err("interruption hook requires the exact disposable candidate executable".into());
    }
    let bundled = runtime_update::verify_bundle(&source)?;
    if bundled.source_commit != env!("BEZ_SOURCE_COMMIT") || bundled.source_commit == expected {
        return Err("interruption hook candidate/runtime identities do not differ".into());
    }
    // Real installer controls staging, journal publication and pointer write.
    // The test process exits inside its acceptance callback without unwinding,
    // leaving the genuine journal for independent runtime recovery.
    runtime_update::install_bundle(&runtime, &source, Some(expected), |installed| {
        if runtime_update::current_directory(&runtime)?.as_deref() != Some(installed) {
            return Err("interruption hook did not reach the durable active pointer".into());
        }
        std::process::exit(47);
    })?;
    Err("disposable interruption did not reach the acceptance callback".into())
}

pub(super) fn watch_updates() -> Result<String> {
    if os::FRESH_UPDATER_HANDOFF_ENABLED {
        os::updater_candidate_startup_gate(&native_cli::state_dir()?, &runtime_root()?)?;
    }
    let mut next = Instant::now();
    let mut last_request = None;
    let mut successor_floor = 0;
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
                let worker = stable_binary("bez")?;
                let result = checked(
                    &worker.to_string_lossy(),
                    &["auto-update", "run"],
                    None,
                    600,
                );
                if let Err(error) = result {
                    let _ = save_update("error", None, Some(error.to_string()));
                } else if let Ok(Some(generation)) = os::claim_installed_updater_successor(
                    &native_cli::state_dir()?,
                    &runtime_root()?,
                    &worker,
                    successor_floor,
                ) {
                    successor_floor = generation;
                    if os::FRESH_UPDATER_HANDOFF_ENABLED {
                        match os::try_updater_successor_handoff(
                            &native_cli::state_dir()?, &runtime_root()?, generation,
                        ) {
                            // This watcher retires itself, not another process,
                            // and only after exact v1 ownership was committed.
                            Ok(true) => return Ok(String::new()),
                            Ok(false) | Err(_) => {
                                eprintln!("Updater ownership transfer not admitted");
                            }
                        }
                    } else {
                        eprintln!("Recorded verified pending updater handoff (no process change)");
                    }
                }
            }
            next = Instant::now() + Duration::from_secs(900);
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn launcher_keeps_unicode_profiles_and_quotes_literal_paths() {
        let bytes = launcher_source(
            Path::new(r"C:\Users\Тест\O'Brien\BezVPN"),
            Path::new(r"C:\Users\Тест\runtime"),
        );
        assert_eq!(&bytes[..3], &[0xef, 0xbb, 0xbf]);
        let body = std::str::from_utf8(&bytes[3..]).unwrap();
        assert!(body.contains("Тест"));
        assert!(body.contains("O''Brien"));
        assert!(body.contains("current.json"));
        assert!(body.contains("& $Binary @args"));
        assert!(!body.contains("configToken"));
    }
}

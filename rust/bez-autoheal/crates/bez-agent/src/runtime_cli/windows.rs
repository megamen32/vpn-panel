//! Per-user Windows desktop lifecycle. Policy and update transactions stay shared.
use super::*;
use bez_platform::adapters::windows_native as os;

/// The name people type.
pub(super) const LAUNCHER: &str = "bez";
pub(super) const WITH_TRAY: bool = true;
/// Where Windows keeps its list of the programs of this user.
const PROGRAM_ENTRY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\BezVPN";
pub(super) use super::plain_services::{capture, reload, restore, Backup};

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
    // The programs live in a folder that changes with every version, so the
    // shortcut takes its icon from a file with a constant place.
    let icon = root.join("bez.ico");
    write_private(&icon, include_bytes!("../../../../assets/icon/app.ico"))?;
    let script = format!(
        r#"$ErrorActionPreference='Stop'
$Bin='{}'
$Programs=[Environment]::GetFolderPath([Environment+SpecialFolder]::Programs)
$Directory=Join-Path $Programs 'Bez'
[void][IO.Directory]::CreateDirectory($Directory)
# WScript.Shell keeps only letters of the system code page: a Russian account
# name on English Windows became "????" and the shortcut opened nothing. The
# link object of the shell is Unicode, but it opens only an existing file.
$Draft=Join-Path $Directory 'Bez-new.lnk'
[IO.File]::WriteAllBytes($Draft,[byte[]]@())
$Item=(New-Object -ComObject Shell.Application).NameSpace([string]$Directory).ParseName('Bez-new.lnk')
if(-not $Item){{throw 'The Start menu folder is unavailable'}}
$Shortcut=$Item.GetLink
# Absolute normalized Win32 paths, not mixed separators or a command line.
$Shortcut.Path=[IO.Path]::GetFullPath('{}')
$Launcher=[IO.Path]::GetFullPath('{}')
$Shortcut.Arguments='-NoLogo -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File "{{0}}" web' -f $Launcher
$Shortcut.WorkingDirectory=[IO.Path]::GetFullPath('{}')
$Shortcut.ShowCommand=7
$Shortcut.SetIconLocation([IO.Path]::GetFullPath('{}'),0)
$Shortcut.Save()
Move-Item -LiteralPath $Draft -Destination (Join-Path $Directory 'Bez.lnk') -Force
$Existing=[Environment]::GetEnvironmentVariable('Path','User')
$Rest=@($Existing -split ';'|Where-Object {{$_ -and $_.TrimEnd('\') -ine $Bin.TrimEnd('\')}})
[Environment]::SetEnvironmentVariable('Path',(@($Bin)+$Rest -join ';'),'User')
"#,
        quote_ps(&root.join("bin")),
        quote_ps(&powershell()?),
        quote_ps(&launcher()?),
        quote_ps(&root),
        quote_ps(&icon)
    );
    run_script(&script)?;
    list_program()
}
/// Puts BezVPN into the list of installed programs in the settings of Windows.
/// Also a client that has updated itself gets there, at its next start.
pub(super) fn list_program() -> Result<()> {
    let root = native_cli::state_dir()?;
    if !launcher()?.is_file() {
        return Ok(());
    }
    let remove = format!(
        "\"{}\" -NoLogo -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File \"{}\" remove",
        powershell()?.display(),
        launcher()?.display()
    );
    let icon = root.join("bez.ico").display().to_string();
    let folder = root.display().to_string();
    let reg = os::system_executable("reg.exe")?;
    [
        ("DisplayName", "REG_SZ", "BezVPN"),
        ("DisplayIcon", "REG_SZ", &icon),
        ("InstallLocation", "REG_SZ", &folder),
        ("UninstallString", "REG_SZ", &remove),
        ("NoModify", "REG_DWORD", "1"),
        ("NoRepair", "REG_DWORD", "1"),
    ]
    .iter()
    .try_for_each(|(name, kind, value)| {
        let words = [
            "add",
            PROGRAM_ENTRY,
            "/v",
            name,
            "/t",
            kind,
            "/d",
            value,
            "/f",
        ];
        checked(&reg.to_string_lossy(), &words, None, 10).map(|_| ())
    })
}
/// Runs a script of our own and waits for it.
fn run_script(script: &str) -> Result<()> {
    // A BOM-bearing file preserves Unicode profiles even with PowerShell 5's
    // legacy console input codepage. No credential is embedded in this helper.
    let registration = native_cli::state_dir()?.join(".desktop-registration.ps1");
    let mut bytes = vec![0xef, 0xbb, 0xbf];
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
/// Undoes `register_startup`, whatever is left of it.
fn forget_startup() -> Result<()> {
    run_script(&format!(
        r#"$ErrorActionPreference='Stop'
$Bin='{}'
Remove-ItemProperty -LiteralPath 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'Bez' -ErrorAction SilentlyContinue
$Directory=Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::Programs)) 'Bez'
Remove-Item -LiteralPath (Join-Path $Directory 'Bez.lnk') -Force -ErrorAction SilentlyContinue
if((Test-Path -LiteralPath $Directory) -and -not (Get-ChildItem -LiteralPath $Directory -Force)){{Remove-Item -LiteralPath $Directory}}
$Existing=[Environment]::GetEnvironmentVariable('Path','User')
$Rest=@($Existing -split ';'|Where-Object {{$_ -and $_.TrimEnd('\') -ine $Bin.TrimEnd('\')}})
[Environment]::SetEnvironmentVariable('Path',($Rest -join ';'),'User')
if(Test-Path -LiteralPath 'Registry::{}'){{Remove-Item -LiteralPath 'Registry::{}' -Recurse}}
"#,
        quote_ps(&native_cli::state_dir()?.join("bin")),
        PROGRAM_ENTRY,
        PROGRAM_ENTRY
    ))
}
/// A program that works cannot delete its own file, so a script outside waits
/// for its end and does it.
fn delete_after_us(paths: &[PathBuf]) -> Result<()> {
    use std::os::windows::process::CommandExt;
    let list = paths
        .iter()
        .map(|path| format!("'{}'", quote_ps(path)))
        .collect::<Vec<_>>()
        .join(",");
    let own = std::process::id();
    let script = format!(
        r#"$ErrorActionPreference='SilentlyContinue'
Wait-Process -Id {own} -Timeout 60
foreach($Path in @({list})){{
 foreach($Try in 1..40){{
  if(-not (Test-Path -LiteralPath $Path)){{break}}
  Remove-Item -LiteralPath $Path -Recurse -Force
  Start-Sleep -Milliseconds 250
 }}
}}
Remove-Item -LiteralPath $PSCommandPath -Force
"#
    );
    let file = std::env::temp_dir().join(format!("bezvpn-remove-{own}.ps1"));
    fs::write(&file, [&[0xef, 0xbb, 0xbf], script.as_bytes()].concat())?;
    // Without a window, and it outlives the console it was started from.
    std::process::Command::new(powershell()?)
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
        ])
        .arg(&file)
        .current_dir(std::env::temp_dir())
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .creation_flags(0x0800_0000 | 0x0000_0200)
        .spawn()?;
    Ok(())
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
    delete_after_us(&[programs, root.join("bin"), root.join("bez.ico")])?;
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
        &[],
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

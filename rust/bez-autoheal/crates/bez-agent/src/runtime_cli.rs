//! Native launchd lifecycle and verified complete-client updates.
use crate::native_cli::{self, Result};
use bez_platform::runtime_update::{self, Manifest};
use serde_json::{json, Value};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const WEB_LABEL: &str = "com.bezrabotnyi.bez-web";
const TRAY_LABEL: &str = "com.bezrabotnyi.bez-tray";
const UPDATE_LABEL: &str = "com.bezrabotnyi.bez-auto-update";
pub fn supports(args: &[String]) -> bool {
    matches!(
        args.first().map(String::as_str),
        Some("runtime" | "web" | "tray" | "upgrade" | "auto-update" | "setup-privileges")
    )
}
fn home() -> Result<PathBuf> {
    Ok(std::env::var_os("HOME").ok_or("HOME is missing")?.into())
}
pub fn runtime_root() -> Result<PathBuf> {
    Ok(std::env::var_os("BEZ_RUNTIME_ROOT")
        .map(PathBuf::from)
        .unwrap_or(home()?.join(".local/lib/bez-rust")))
}
fn platform_required() -> Result<()> {
    if !cfg!(target_os = "macos") {
        return Err("native desktop service lifecycle requires macOS".into());
    }
    Ok(())
}
fn stop_latch() -> Result<()> {
    if home()?
        .join("Library/Application Support/BezCanary/STOP.json")
        .symlink_metadata()
        .is_ok()
    {
        return Err("Bez canary STOP latch blocks runtime changes".into());
    }
    Ok(())
}
pub fn execute(args: &[String]) -> Result<String> {
    let p = args.iter().map(String::as_str).collect::<Vec<_>>();
    match p.as_slice(){
        ["runtime","identity"]|["runtime","identity","--json"]=>Ok(format!("{}\n",json!({
            "schema":"bez.runtime.identity.v1","version":env!("BEZ_RELEASE_VERSION"),
            "sourceCommit":env!("BEZ_SOURCE_COMMIT"),"platform":runtime_update::host_platform()?,
            "engine":"rust"
        }))),
        ["runtime","verify"]=>Ok(format!("{}\n",serde_json::to_string_pretty(&runtime_update::current_manifest(&runtime_root()?)?)?)),
        ["runtime","verify",directory]=>Ok(format!("{}\n",serde_json::to_string_pretty(&runtime_update::verify_bundle(Path::new(directory))?)?)),
        ["runtime","install",directory,"--expected",expected]=>{
            platform_required()?;stop_latch()?;
            install(Path::new(directory),if *expected=="none"{None}else{Some(*expected)})
        }
        ["runtime","bootstrap",directory]=>bootstrap(Path::new(directory)),
        ["runtime","recover"]=>{
            platform_required()?;
            #[cfg(unix)] {let recovered=runtime_update::recover_interrupted(&runtime_root()?)?;if recovered {reload_loaded_services()?;}
            Ok(format!("{}\n",json!({"recovered":recovered})))}
            #[cfg(not(unix))] {Err("native runtime activation requires a platform adapter".into())}
        }
        ["setup-privileges"]=>authorize_components(),
        ["web"]=>{
            platform_required()?;ensure_service(WEB_LABEL,true)?;
            wait_web(None,Duration::from_secs(12))?;
            checked("/usr/bin/open",&["http://127.0.0.1:28110/"],None,5)?;
            Ok("Bez: http://127.0.0.1:28110/\n".into())
        }
        ["tray"]|["tray","start"]=>{
            platform_required()?;ensure_service(WEB_LABEL,true)?;wait_web(None,Duration::from_secs(12))?;
            ensure_service(TRAY_LABEL,true)?;Ok("Bez: значок в строке меню включён\n".into())
        }
        ["tray","stop"]=>{
            platform_required()?;let _=run_launch(&["bootout",&job(TRAY_LABEL)?],5)?;
            Ok("Bez: значок скрыт; подключение сохранено\n".into())
        }
        ["tray","status"]=>{
            platform_required()?;Ok(checked(&stable_binary("bez-tray")?.to_string_lossy(),&["--inspect"],None,5)?)
        }
        ["upgrade"]=>upgrade(false),
        ["auto-update"]|["auto-update","status"]=>Ok(format!("{}\n",update_status()?)),
        ["auto-update","on"]=>{
            platform_required()?;stop_latch()?;native_cli::client_configuration()?;
            write_private(&native_cli::state_dir()?.join("auto-update"),b"enabled=1\n")?;
            ensure_service(UPDATE_LABEL,false)?;
            Ok("bez: автообновление полного клиента включено; проверка каждые 15 минут\n".into())
        }
        ["auto-update","off"]=>{
            write_private(&native_cli::state_dir()?.join("auto-update"),b"enabled=0\n")?;
            Ok("bez: автообновление выключено; ручное обновление доступно\n".into())
        }
        ["auto-update","check"]=>check_update(),
        ["auto-update","now"]=>{
            platform_required()?;stop_latch()?;
            write_private(&native_cli::state_dir()?.join("auto-update-request"),b"requested\n")?;
            save_update("queued",None,None)?;
            ensure_service(UPDATE_LABEL,false)?;
            let r=run_launch(&["kickstart",&job(UPDATE_LABEL)?],5)?;
            if r.status!=0{return Err("cannot start native updater".into());}
            Ok("bez: обновление полного клиента запущено\n".into())
        }
        ["auto-update","reconcile"]=>{
            if update_enabled()?||native_cli::state_dir()?.join("auto-update-request").exists(){platform_required()?;ensure_service(UPDATE_LABEL,false)?;}
            Ok(String::new())
        }
        ["auto-update","run"]=>{
            let request=native_cli::state_dir()?.join("auto-update-request");
            if !request.exists()&&!update_enabled()?{return Ok(String::new());}
            let result=upgrade(true);
            // Preserve a failed explicit request for a later checked retry.
            if result.is_ok()&&request.exists(){fs::remove_file(request)?;}
            result
        }
        _=>Err("usage: bez runtime identity|verify [DIR]|install DIR --expected COMMIT|recover; bez tray start|stop|status; bez auto-update on|off|status|check|now".into())
    }
}
fn trusted_packaged_file(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let metadata = fs::symlink_metadata(path)?;
        if !metadata.file_type().is_file()
            || metadata.uid() != 0
            || metadata.nlink() != 1
            || metadata.mode() & 0o022 != 0
        {
            return Err("untrusted packaged root component".into());
        }
        let mut ancestor = path.parent();
        while let Some(directory) = ancestor {
            let metadata = fs::symlink_metadata(directory)?;
            if !metadata.file_type().is_dir() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0
            {
                return Err("untrusted packaged root component directory".into());
            }
            ancestor = directory.parent();
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Err("root component verification requires macOS".into())
    }
}
fn verify_privileged_runtime(manifest: &Manifest) -> Result<()> {
    if !cfg!(target_os = "macos") {
        return Ok(());
    }
    let package = Path::new("/Library/Application Support/BezVPN/runtime");
    trusted_packaged_file(&package.join(runtime_update::MANIFEST))?;
    let installed = runtime_update::read_manifest(package)?;
    for name in ["bez-native-xray", "bez-native-dns"] {
        trusted_packaged_file(&package.join(name))?;
    }
    privileged_components_match(manifest, &installed)?;
    // Read the files again against the root-owned package receipt before changing
    // user consumers. A user-only update must not claim newer privileged code.
    runtime_update::verify_bundle(package)?;
    Ok(())
}
fn privileged_components_match(candidate: &Manifest, installed: &Manifest) -> Result<()> {
    for name in ["bez-native-xray", "bez-native-dns"] {
        let expected = candidate
            .artifacts
            .get(name)
            .ok_or("native root artifact is absent")?;
        let packaged = installed
            .artifacts
            .get(name)
            .ok_or("packaged root artifact is absent")?;
        if candidate.platform != installed.platform || expected != packaged {
            return Err("системные компоненты этой сборки требуют актуального пакета Bez; установите пакет перед обновлением клиента".into());
        }
    }
    Ok(())
}

fn authorize_components() -> Result<String> {
    platform_required()?;
    stop_latch()?;
    let setup = Path::new("/Library/Application Support/BezVPN/runtime/bez-setup-root");
    trusted_packaged_file(setup)
        .map_err(|_| "установите актуальный пакет Bez для регистрации системных компонентов")?;
    // Explicit setup/repair only. This is the fixed root-owned package payload;
    // normal DNS, VPN and hosts controls stay in native Rust.
    let script="do shell script \"/bin/bash '/Library/Application Support/BezVPN/runtime/bez-setup-root'\" with administrator privileges with prompt \"Bez: разрешить системные компоненты VPN и DNS\"";
    checked("/usr/bin/osascript", &["-e", script], None, 180)?;
    let value: Value = serde_json::from_str(&checked(
        "/usr/bin/sudo",
        &[
            "-n",
            "/Library/PrivilegedHelperTools/com.bezrabotnyi.bez",
            "proxy-capabilities",
        ],
        None,
        15,
    )?)?;
    let owner: u32 = uid()?.parse()?;
    if value["schema"] != "bez.proxy-control.v1"
        || value["ok"] != true
        || value["durableRestore"] != true
        || value["uid"].as_u64() != Some(u64::from(owner))
    {
        return Err(
            "системные компоненты не подтвердили регистрацию для текущего пользователя".into(),
        );
    }
    Ok("Bez: системные компоненты настроены и проверены\n".into())
}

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
fn run_launch(args: &[&str], seconds: u64) -> Result<native_cli::ProcessResult> {
    native_cli::run(Path::new("/bin/launchctl"), args, None, seconds)
}
fn uid() -> Result<String> {
    Ok(checked("/usr/bin/id", &["-u"], None, 3)?.trim().to_owned())
}
fn job(label: &str) -> Result<String> {
    Ok(format!("gui/{}/{label}", uid()?))
}
fn plist(label: &str) -> Result<PathBuf> {
    Ok(home()?
        .join("Library/LaunchAgents")
        .join(format!("{label}.plist")))
}
fn loaded(label: &str) -> Result<bool> {
    Ok(run_launch(&["print", &job(label)?], 4)?.status == 0)
}
fn stable_binary(name: &str) -> Result<PathBuf> {
    if !runtime_update::REQUIRED_FILES.contains(&name) {
        return Err("invalid runtime component".into());
    }
    let root = runtime_root()?;
    if runtime_update::current_manifest(&root)?.is_some() {
        return Ok(root.join("current").join(name));
    }
    let path = std::env::current_exe()?
        .parent()
        .ok_or("native executable has no directory")?
        .join(name);
    if !path.is_file() {
        return Err(format!("native runtime component is missing: {name}").into());
    }
    Ok(path)
}
fn xml(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}
fn service_plist(label: &str) -> Result<Vec<u8>> {
    let directory = native_cli::state_dir()?;
    let logs = home()?.join("Library/Logs");
    let contents = service_plist_with(label, &directory, &logs, stable_binary)?;
    fs::create_dir_all(&logs)?;
    Ok(contents)
}
fn service_plist_with(
    label: &str,
    directory: &Path,
    logs: &Path,
    resolve_binary: impl FnOnce(&str) -> Result<PathBuf>,
) -> Result<Vec<u8>> {
    let (binary,args,extra,log)=match label{
        // The tray and dashboard synchronously depend on this HTTP job; do not throttle its OS readbacks.
        WEB_LABEL=>("bez",vec!["serve","--port","28110"],"<key>KeepAlive</key><true/><key>ProcessType</key><string>Interactive</string>","BezVPN-web.log"),
        TRAY_LABEL=>("bez-tray",vec![],"<key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict><key>LimitLoadToSessionType</key><string>Aqua</string><key>ProcessType</key><string>Interactive</string>","BezVPN-tray.log"),
        UPDATE_LABEL=>("bez",vec!["auto-update","run"],"<key>StartInterval</key><integer>900</integer><key>ProcessType</key><string>Background</string>","BezVPN-auto-update.log"),
        _=>return Err("invalid native service label".into()),
    };
    let executable = resolve_binary(binary)?;
    let mut arguments = format!("<string>{}</string>", xml(&executable.to_string_lossy()));
    for arg in args {
        arguments.push_str(&format!("<string>{}</string>", xml(arg)));
    }
    let out = xml(&logs.join(log).to_string_lossy());
    Ok(format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?><!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\"><plist version=\"1.0\"><dict><key>Label</key><string>{label}</string><key>ProgramArguments</key><array>{arguments}</array><key>RunAtLoad</key><true/>{extra}<key>ThrottleInterval</key><integer>10</integer><key>EnvironmentVariables</key><dict><key>BEZ_DESKTOP_STATE_DIR</key><string>{}</string><key>BEZ_XRAY_CONFIG</key><string>{}</string></dict><key>StandardOutPath</key><string>{out}</string><key>StandardErrorPath</key><string>{out}</string></dict></plist>",xml(&directory.to_string_lossy()),xml(&directory.join("config.json").to_string_lossy())).into_bytes())
}
fn ensure_service(label: &str, enable: bool) -> Result<()> {
    stop_latch()?;
    let target = plist(label)?;
    let contents = service_plist(label)?;
    let same = fs::read(&target).is_ok_and(|v| v == contents);
    let was_loaded = loaded(label)?;
    if !same {
        if was_loaded && label == UPDATE_LABEL {
            return Ok(());
        }
        if was_loaded {
            let r = run_launch(&["bootout", &job(label)?], 5)?;
            if r.status != 0 {
                return Err("cannot unload old native service".into());
            }
        }
        write_private(&target, &contents)?;
    }
    if enable {
        let r = run_launch(&["enable", &job(label)?], 4)?;
        if r.status != 0 {
            return Err("cannot enable native service".into());
        }
    }
    if was_loaded && same && enable {
        let r = run_launch(&["kickstart", &job(label)?], 5)?;
        if r.status != 0 {
            return Err("cannot start native service".into());
        }
    }
    if !was_loaded || !same {
        let domain = format!("gui/{}", uid()?);
        let path = target.to_string_lossy();
        let r = run_launch(&["bootstrap", &domain, &path], 8)?;
        if r.status != 0 {
            return Err(format!(
                "cannot bootstrap native service: {}",
                r.stderr.chars().take(200).collect::<String>()
            )
            .into());
        }
    }
    Ok(())
}
fn reload_service(label: &str) -> Result<()> {
    if loaded(label)? {
        let result = run_launch(&["bootout", &job(label)?], 8)?;
        if result.status != 0 {
            return Err("cannot unregister previous native service".into());
        }
    }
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
fn recover_pending_runtime() -> Result<()> {
    #[cfg(unix)]
    if runtime_update::recover_interrupted(&runtime_root()?)? && cfg!(target_os = "macos") {
        reload_loaded_services()?;
    }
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
    // Decimal curl timeouts must use a stable locale (the desktop may use comma decimals).
    let out = checked(
        "/usr/bin/env",
        &[
            "LC_ALL=C",
            "/usr/bin/curl",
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
        ],
        None,
        milliseconds.div_ceil(1000),
    )?;
    Ok(serde_json::from_str(&out)?)
}
fn api_state(timeout: Duration) -> Result<Value> {
    api_state_at("http://127.0.0.1:28110/api/v1/state", timeout)
}
fn validate_tray_receipt(output: &str, started: u64) -> Result<()> {
    let receipt: Value = serde_json::from_str(output)?;
    if receipt["statusItemVisible"] != true {
        return Err("tray status item is not visible".into());
    }
    if receipt["buttonWindowVisible"] != true {
        return Err("tray button window is not visible".into());
    }
    if !receipt["observedAtMs"]
        .as_u64()
        .is_some_and(|observed| observed >= started)
    {
        return Err("tray receipt predates the native restart".into());
    }
    if receipt["renderer"] != "rust-appkit" {
        return Err("tray renderer is not rust-appkit".into());
    }
    if receipt["apiConnected"] != true {
        return Err("tray cannot read the native Web API".into());
    }
    Ok(())
}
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
        &directory.join("bez").to_string_lossy(),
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
#[cfg(unix)]
fn install(directory: &Path, expected: Option<&str>) -> Result<String> {
    install_with_start(directory, expected, false)
}
#[cfg(unix)]
fn install_with_start(
    directory: &Path,
    expected: Option<&str>,
    start_services: bool,
) -> Result<String> {
    native_cli::client_configuration()?;
    let manifest = runtime_update::verify_bundle(directory)?;
    verify_identity(directory, &manifest)?;
    verify_privileged_runtime(&manifest)?;
    let backups = capture_services()?;
    let web_was_loaded = backups[0].loaded || start_services;
    let tray_was_loaded = backups[1].loaded || start_services;
    let mut consumers_touched = false;
    let result = runtime_update::install_bundle(&runtime_root()?, directory, expected, |path| {
        (|| -> Result<()> {
            verify_identity(path, &manifest)?;
            consumers_touched = web_was_loaded || tray_was_loaded;
            if web_was_loaded {
                reload_service(WEB_LABEL)?;
                wait_web(Some(&manifest.source_commit), Duration::from_secs(15))?;
            }
            if tray_was_loaded {
                let started = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis() as u64;
                reload_service(TRAY_LABEL)?;
                wait_native_tray(
                    started,
                    Duration::from_secs(10),
                    Duration::from_millis(150),
                    || {
                        checked(
                            &path.join("bez-tray").to_string_lossy(),
                            &["--inspect"],
                            None,
                            3,
                        )
                    },
                )?;
            }
            if start_services {
                let output = checked(
                    &home()?.join(".local/bin/bez").to_string_lossy(),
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
        Ok(receipt) => Ok(format!("{}\n", serde_json::to_string(&receipt)?)),
        Err(error) => {
            // A rejected compare-and-swap never touched consumers. Preserve any
            // concurrently accepted release instead of replaying stale plists.
            if !consumers_touched {
                return Err(error.into());
            }
            // Pointer rollback happens under the store's lock; reload exactly the
            // restored pair so long-lived consumers return with it.
            let restored = restore_services(&backups);
            if let Err(restore) = restored {
                return Err(format!("{error}; restored service restart failed: {restore}").into());
            }
            Err(error.into())
        }
    }
}
#[cfg(not(unix))]
fn install(_directory: &Path, _expected: Option<&str>) -> Result<String> {
    Err("native runtime install needs platform activation adapter".into())
}

#[derive(Clone)]
struct ServiceBackup {
    label: &'static str,
    bytes: Option<Vec<u8>>,
    loaded: bool,
    disabled: bool,
}
fn capture_services() -> Result<Vec<ServiceBackup>> {
    let domain = format!("gui/{}", uid()?);
    let disabled = run_launch(&["print-disabled", &domain], 5)?.stdout;
    [WEB_LABEL, TRAY_LABEL]
        .into_iter()
        .map(|label| {
            let path = plist(label)?;
            let bytes = if path.exists() {
                Some(read_small(&path, 64 * 1024)?)
            } else {
                None
            };
            Ok(ServiceBackup {
                label,
                bytes,
                loaded: loaded(label)?,
                disabled: disabled
                    .lines()
                    .any(|line| line.contains(&format!("\"{label}\"")) && line.contains("=> true")),
            })
        })
        .collect()
}
fn restore_services(backups: &[ServiceBackup]) -> Result<()> {
    for old in backups {
        if loaded(old.label)? {
            let r = run_launch(&["bootout", &job(old.label)?], 5)?;
            if r.status != 0 {
                return Err("cannot stop failed native service for rollback".into());
            }
        }
        let path = plist(old.label)?;
        if let Some(bytes) = &old.bytes {
            write_private(&path, bytes)?;
        } else if path.exists() {
            fs::remove_file(&path)?;
        }
        let verb = if old.disabled { "disable" } else { "enable" };
        let r = run_launch(&[verb, &job(old.label)?], 5)?;
        if r.status != 0 {
            return Err("cannot restore service enable state".into());
        }
        if old.loaded {
            let domain = format!("gui/{}", uid()?);
            let path = path.to_string_lossy();
            let r = run_launch(&["bootstrap", &domain, &path], 8)?;
            if r.status != 0 {
                return Err("cannot restore previous native service".into());
            }
        }
    }
    Ok(())
}
#[cfg(unix)]
fn bootstrap(directory: &Path) -> Result<String> {
    use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
    platform_required()?;
    stop_latch()?;
    native_cli::client_configuration()?;
    let manifest = runtime_update::verify_bundle(directory)?;
    verify_identity(directory, &manifest)?;
    verify_privileged_runtime(&manifest)?;
    let root = runtime_root()?;
    let prior = runtime_update::current_manifest(&root)?;
    let expected = prior.as_ref().map(|m| m.source_commit.as_str());
    let launcher = home()?.join(".local/bin/bez");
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
    for old in capture_services()? {
        if let Some(bytes) = old.bytes {
            write_private(&backup.join(format!("{}.plist", old.label)), &bytes)?;
        }
    }
    // This symlink is staged before the transaction. Once current changes, CLI,
    // API and tray all resolve the same immutable directory. Acceptance checks
    // the real public launcher before the transaction can be committed.
    let target = root.join("current/bez");
    let temporary = launcher
        .parent()
        .unwrap()
        .join(format!(".bez-native-{}", std::process::id()));
    symlink(&target, &temporary)?;
    if let Err(error) = fs::rename(&temporary, &launcher) {
        let _ = fs::remove_file(temporary);
        return Err(error.into());
    }
    let result = install_with_start(directory, expected, true);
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
    result
}
#[cfg(not(unix))]
fn bootstrap(_directory: &Path) -> Result<String> {
    Err("native bootstrap requires platform adapter".into())
}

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
        File::open(parent)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(temp);
    }
    result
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
fn update_enabled() -> Result<bool> {
    let path = native_cli::state_dir()?.join("auto-update");
    Ok(
        match read_small(&path, 1024).map(|v| String::from_utf8_lossy(&v).into_owned()) {
            Ok(s) => s.lines().any(|l| l == "enabled=1"),
            Err(_) if !path.exists() => false,
            Err(e) => return Err(e),
        },
    )
}
pub fn update_status() -> Result<Value> {
    let root = native_cli::state_dir()?;
    let mut status = match read_small(&root.join("cli-update-status.json"), 16 * 1024) {
        Ok(bytes) if bytes.len() <= 16 * 1024 => {
            serde_json::from_slice::<Value>(&bytes).unwrap_or(json!({}))
        }
        _ => json!({}),
    };
    if !status.is_object() {
        status = json!({});
    }
    status["currentVersion"] = json!(env!("BEZ_RELEASE_VERSION"));
    status["sourceCommit"] = json!(env!("BEZ_SOURCE_COMMIT"));
    status["autoUpdateEnabled"] = json!(update_enabled()?);
    if status.get("state").is_none() {
        status["state"] = json!("idle");
    }
    Ok(status)
}
fn save_update(state: &str, latest: Option<&Manifest>, error: Option<String>) -> Result<()> {
    let mut status = update_status()?;
    status["state"] = json!(state);
    status["latestVersion"] = json!(latest.map(|m| m.version.as_str()));
    status["latestSourceCommit"] = json!(latest.map(|m| m.source_commit.as_str()));
    status["updateAvailable"] =
        json!(latest.is_some_and(|m| m.source_commit != env!("BEZ_SOURCE_COMMIT")));
    status["workerPid"] = if matches!(state, "checking" | "updating") {
        json!(std::process::id())
    } else {
        Value::Null
    };
    status["error"] = json!(error);
    status["checkedAt"] =
        json!(checked("/bin/date", &["-u", "+%Y-%m-%dT%H:%M:%SZ"], None, 3)?.trim());
    write_private(
        &native_cli::state_dir()?.join("cli-update-status.json"),
        &serde_json::to_vec(&status)?,
    )
}
fn curl_auth() -> Result<(String, Vec<u8>)> {
    let config = native_cli::client_configuration()?;
    // Config is private stdin; credentials never become command arguments.
    let header = serde_json::to_string(&format!("Authorization: Bearer {}", config.config_token))?;
    Ok((
        config.base_url.trim_end_matches('/').to_owned(),
        format!("header = {header}\n").into_bytes(),
    ))
}
fn fetch_manifest() -> Result<Manifest> {
    let (base, auth) = curl_auth()?;
    let platform = runtime_update::host_platform()?;
    let url = format!("{base}/install/bez/runtime/{platform}/manifest.json");
    let bytes = checked(
        "/usr/bin/curl",
        &[
            "-q",
            "--proto",
            "=https",
            "--config",
            "-",
            "--fail",
            "--silent",
            "--show-error",
            "--connect-timeout",
            "8",
            "--max-time",
            "20",
            "--max-filesize",
            "16384",
            &url,
        ],
        Some(&auth),
        25,
    )?;
    if bytes.len() > 16 * 1024 {
        return Err("native release manifest exceeds bound".into());
    }
    let root = runtime_root()?;
    fs::create_dir_all(&root)?;
    let tmp = root.join(format!(".manifest-check-{}", std::process::id()));
    fs::create_dir(&tmp)?;
    let result = (|| -> Result<Manifest> {
        write_private(&tmp.join(runtime_update::MANIFEST), bytes.as_bytes())?;
        Ok(runtime_update::read_manifest(&tmp)?)
    })();
    let _ = fs::remove_dir_all(tmp);
    let manifest = result?;
    let installed = bez_platform::persistence::Version::parse(env!("BEZ_RELEASE_VERSION"))?;
    if bez_platform::persistence::Version::parse(&manifest.version)? < installed {
        return Err("server offered older native client version".into());
    }
    Ok(manifest)
}
fn check_update() -> Result<String> {
    recover_pending_runtime()?;
    let installed = runtime_update::current_manifest(&runtime_root()?)?;
    let installed_commit = installed
        .as_ref()
        .map_or(env!("BEZ_SOURCE_COMMIT"), |m| m.source_commit.as_str());
    save_update("checking", None, None)?;
    match fetch_manifest() {
        Ok(manifest) => {
            let available = manifest.source_commit != installed_commit;
            save_update(
                if available { "available" } else { "checked" },
                Some(&manifest),
                None,
            )?;
            Ok(if available {
                format!(
                    "bez: доступен полный клиент {} ({})\n",
                    manifest.version,
                    &manifest.source_commit[..8]
                )
            } else {
                format!(
                    "bez: установлена актуальная native-сборка {}\n",
                    manifest.version
                )
            })
        }
        Err(error) => {
            save_update("error", None, Some(error.to_string()))?;
            Err(error)
        }
    }
}
fn upgrade(_background: bool) -> Result<String> {
    platform_required()?;
    stop_latch()?;
    recover_pending_runtime()?;
    save_update("checking", None, None)?;
    let result = (|| -> Result<String> {
        let current = runtime_update::current_manifest(&runtime_root()?)?;
        let installed_commit = current
            .as_ref()
            .map_or(env!("BEZ_SOURCE_COMMIT"), |m| m.source_commit.as_str());
        let manifest = fetch_manifest()?;
        if manifest.source_commit == installed_commit {
            save_update("checked", Some(&manifest), None)?;
            return Ok(format!("bez: актуальная версия {}\n", manifest.version));
        }
        let expected = current.as_ref().map(|m| m.source_commit.as_str());
        let root = runtime_root()?;
        let stage = root.join(format!(
            ".download-{}-{}",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs()
        ));
        fs::create_dir(&stage)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&stage, fs::Permissions::from_mode(0o700))?;
        }
        let attempt = (|| -> Result<String> {
            write_private(
                &stage.join(runtime_update::MANIFEST),
                &serde_json::to_vec(&manifest)?,
            )?;
            let (base, auth) = curl_auth()?;
            for name in runtime_update::REQUIRED_FILES {
                let url = format!(
                    "{base}/install/bez/runtime/{}/{}/{name}",
                    manifest.platform, manifest.source_commit
                );
                let path = stage.join(name);
                let output = path.to_string_lossy();
                checked(
                    "/usr/bin/curl",
                    &[
                        "-q",
                        "--proto",
                        "=https",
                        "--config",
                        "-",
                        "--fail",
                        "--silent",
                        "--show-error",
                        "--connect-timeout",
                        "8",
                        "--max-time",
                        "120",
                        "--max-filesize",
                        "134217728",
                        "--output",
                        &output,
                        &url,
                    ],
                    Some(&auth),
                    125,
                )?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    fs::set_permissions(&path, fs::Permissions::from_mode(0o755))?;
                }
            }
            runtime_update::verify_bundle(&stage)?;
            save_update("updating", Some(&manifest), None)?;
            let out = install(&stage, expected)?;
            save_update("updated", Some(&manifest), None)?;
            Ok(out)
        })();
        let _ = fs::remove_dir_all(stage);
        attempt
    })();
    if let Err(error) = &result {
        let _ = save_update("error", None, Some(error.to_string()));
    }
    result
}
#[cfg(test)]
mod tests {
    use super::*;

    fn rendered_service(label: &str) -> String {
        String::from_utf8(
            service_plist_with(
                label,
                Path::new("/fixture/Application Support/BezVPN"),
                Path::new("/fixture/Library/Logs"),
                |binary| Ok(Path::new("/fixture/runtime/current").join(binary)),
            )
            .unwrap(),
        )
        .unwrap()
    }

    fn process_type(plist: &str) -> &str {
        assert_eq!(plist.matches("<key>ProcessType</key>").count(), 1);
        plist
            .split_once("<key>ProcessType</key><string>")
            .unwrap()
            .1
            .split_once("</string>")
            .unwrap()
            .0
    }

    #[test]
    fn native_web_launchd_contract_is_interactive_for_its_http_consumers() {
        let plist = rendered_service(WEB_LABEL);
        assert_eq!(
            process_type(&plist),
            "Interactive",
            "the tray and dashboard synchronously depend on this HTTP service; Background throttles its native OS readbacks",
        );
        assert!(plist.contains("<key>Label</key><string>com.bezrabotnyi.bez-web</string>"));
        assert!(plist.contains("<key>ProgramArguments</key><array><string>/fixture/runtime/current/bez</string><string>serve</string><string>--port</string><string>28110</string></array>"));
        assert!(plist.contains("<key>KeepAlive</key><true/>"));
        assert!(plist.contains("<key>RunAtLoad</key><true/>"));
        assert!(plist.contains(
            "<key>BEZ_DESKTOP_STATE_DIR</key><string>/fixture/Application Support/BezVPN</string>"
        ));
    }

    #[test]
    fn native_other_jobs_keep_their_own_launchd_resource_and_lifecycle_contracts() {
        let tray = rendered_service(TRAY_LABEL);
        assert_eq!(process_type(&tray), "Interactive");
        assert!(tray.contains("<key>ProgramArguments</key><array><string>/fixture/runtime/current/bez-tray</string></array>"));
        assert!(tray.contains("<key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>"));
        assert!(tray.contains("<key>LimitLoadToSessionType</key><string>Aqua</string>"));

        let update = rendered_service(UPDATE_LABEL);
        assert_eq!(process_type(&update), "Background");
        assert!(update.contains("<key>ProgramArguments</key><array><string>/fixture/runtime/current/bez</string><string>auto-update</string><string>run</string></array>"));
        assert!(update.contains("<key>StartInterval</key><integer>900</integer>"));
        assert!(!update.contains("<key>KeepAlive</key>"));
        assert!(update.contains("<key>RunAtLoad</key><true/>"));
    }
    fn delayed_api_response(delay: Duration) -> (String, std::thread::JoinHandle<()>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let server = std::thread::spawn(move || {
            let until = Instant::now() + Duration::from_secs(5);
            let mut stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error)
                        if error.kind() == std::io::ErrorKind::WouldBlock
                            && Instant::now() < until =>
                    {
                        std::thread::sleep(Duration::from_millis(1))
                    }
                    Err(error) => panic!("HTTP fixture accept failed: {error}"),
                }
            };
            stream
                .set_read_timeout(Some(Duration::from_secs(1)))
                .unwrap();
            let mut request = Vec::new();
            while !request.windows(4).any(|bytes| bytes == b"\r\n\r\n") {
                let mut bytes = [0; 1024];
                let count = stream.read(&mut bytes).unwrap();
                assert!(count > 0 && request.len() + count <= 8192);
                request.extend_from_slice(&bytes[..count]);
            }
            let body = json!({"schema":"bez.desktop.state.v1","runtimeEngine":"rust",
                "sourceCommit":"a".repeat(40)})
            .to_string();
            write!(stream,"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",body.len()).unwrap();
            let split = body.len() / 2;
            stream.write_all(&body.as_bytes()[..split]).unwrap();
            stream.flush().unwrap();
            std::thread::sleep(delay);
            let _ = stream.write_all(&body.as_bytes()[split..]);
        });
        (format!("http://{address}/api/v1/state"), server)
    }
    #[test]
    fn native_web_readiness_accepts_complete_body_slower_than_two_seconds() {
        let (url, server) = delayed_api_response(Duration::from_millis(2200));
        let result = api_state_at(&url, Duration::from_secs(4));
        assert!(
            server.join().is_ok(),
            "HTTP fixture failed; request result: {result:?}"
        );
        let state = result.unwrap();
        assert_eq!(state["schema"], "bez.desktop.state.v1");
        assert_eq!(state["sourceCommit"], "a".repeat(40));
    }
    #[test]
    fn native_web_readiness_honors_the_remaining_request_budget() {
        let (url, server) = delayed_api_response(Duration::from_millis(160));
        let result = api_state_at(&url, Duration::from_millis(40));
        assert!(
            server.join().is_ok(),
            "HTTP fixture failed; request result: {result:?}"
        );
        assert!(
            result.is_err(),
            "a partial body beyond the request budget must not be accepted"
        );
    }

    fn ready_web_state(commit: &str) -> Value {
        json!({"schema":"bez.desktop.state.v1","runtimeEngine":"rust","sourceCommit":commit})
    }
    #[test]
    fn native_web_readiness_keeps_exact_identity_checks_while_retrying() {
        let expected = "a".repeat(40);
        let mut polls = 0;
        wait_web_with(
            Some(&expected),
            Duration::from_secs(1),
            Duration::ZERO,
            |remaining| {
                assert!(remaining > Duration::ZERO && remaining <= Duration::from_secs(1));
                polls += 1;
                let mut state = ready_web_state(&expected);
                match polls {
                    1 => return Err("startup listener not ready".into()),
                    2 => state["schema"] = json!("legacy"),
                    3 => state["runtimeEngine"] = json!("python"),
                    4 => state["sourceCommit"] = json!("b".repeat(40)),
                    _ => {}
                }
                Ok(state)
            },
        )
        .unwrap();
        assert_eq!(polls, 5);
    }
    #[test]
    fn native_web_readiness_never_accepts_a_valid_response_after_global_deadline() {
        let expected = "a".repeat(40);
        let error = wait_web_with(
            Some(&expected),
            Duration::from_millis(10),
            Duration::ZERO,
            |remaining| {
                std::thread::sleep(remaining + Duration::from_millis(2));
                Ok(ready_web_state(&expected))
            },
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("after the readiness deadline"), "{error}");
    }

    fn ready_tray_receipt(observed: u64) -> Value {
        json!({"statusItemVisible":true,"buttonWindowVisible":true,
            "observedAtMs":observed,"renderer":"rust-appkit","apiConnected":true})
    }
    #[test]
    fn native_tray_readiness_retries_inspect_and_parse_errors_before_fresh_receipt() {
        let mut hidden = ready_tray_receipt(1001);
        hidden["buttonWindowVisible"] = json!(false);
        let mut polls = 0;
        wait_native_tray(1000, Duration::from_secs(1), Duration::ZERO, || {
            polls += 1;
            match polls {
                1 => Err("native UI receipt is stale".into()),
                2 => Ok("{".into()),
                3 => Ok(ready_tray_receipt(999).to_string()),
                4 => Ok(hidden.to_string()),
                _ => Ok(ready_tray_receipt(1001).to_string()),
            }
        })
        .unwrap();
        assert_eq!(polls, 5);
    }
    #[test]
    fn native_tray_readiness_requires_a_usable_api_snapshot() {
        let mut disconnected = ready_tray_receipt(1001);
        disconnected["apiConnected"] = json!(false);
        assert!(validate_tray_receipt(&disconnected.to_string(), 1000).is_err());
        let mut missing = ready_tray_receipt(1001);
        missing.as_object_mut().unwrap().remove("apiConnected");
        assert!(validate_tray_receipt(&missing.to_string(), 1000).is_err());
        let mut polls = 0;
        wait_native_tray(1000, Duration::from_secs(1), Duration::ZERO, || {
            polls += 1;
            Ok(if polls == 1 {
                disconnected.clone()
            } else {
                ready_tray_receipt(1001)
            }
            .to_string())
        })
        .unwrap();
        assert_eq!(
            polls, 2,
            "visible disconnected tray must not complete acceptance"
        );
    }
    #[test]
    fn native_tray_readiness_times_out_with_last_inspection_reason() {
        let timeout = Duration::from_millis(5);
        let before = Instant::now();
        let error = wait_native_tray(1000, timeout, Duration::from_millis(1), || {
            Err("fixture inspect failure".into())
        })
        .unwrap_err()
        .to_string();
        assert!(
            before.elapsed() >= timeout,
            "transient errors must be retried until the deadline"
        );
        assert!(
            error.contains("native tray did not become visible"),
            "{error}"
        );
        assert!(error.contains("fixture inspect failure"), "{error}");
    }
    #[test]
    fn native_tray_readiness_never_accepts_stale_invisible_or_foreign_renderer() {
        let mut cases = Vec::new();
        cases.push(ready_tray_receipt(999));
        let mut hidden = ready_tray_receipt(1001);
        hidden["statusItemVisible"] = json!(false);
        cases.push(hidden);
        let mut hidden = ready_tray_receipt(1001);
        hidden["buttonWindowVisible"] = json!(false);
        cases.push(hidden);
        let mut foreign = ready_tray_receipt(1001);
        foreign["renderer"] = json!("legacy");
        cases.push(foreign);
        for receipt in cases {
            assert!(
                wait_native_tray(1000, Duration::ZERO, Duration::ZERO, || Ok(
                    receipt.to_string()
                ))
                .is_err(),
                "{receipt}"
            );
        }
    }

    #[test]
    fn user_updates_cannot_claim_changed_privileged_components() {
        let artifact = json!({"sha256":"a".repeat(64),"bytes":10});
        let mut value = json!({"schema":"bez.runtime.v1","sourceCommit":"a".repeat(40),
            "version":"1.3.3","platform":"macos-arm64","artifacts":{
                "bez":artifact.clone(),"bez-tray":artifact.clone(),
                "bez-native-xray":artifact.clone(),"bez-native-dns":artifact}});
        let installed: Manifest = serde_json::from_value(value.clone()).unwrap();
        value["sourceCommit"] = json!("b".repeat(40));
        value["artifacts"]["bez"]["sha256"] = json!("b".repeat(64));
        value["artifacts"]["bez-tray"]["sha256"] = json!("b".repeat(64));
        let client_only: Manifest = serde_json::from_value(value.clone()).unwrap();
        assert!(privileged_components_match(&client_only, &installed).is_ok());
        value["artifacts"]["bez-native-dns"]["sha256"] = json!("c".repeat(64));
        let root_changed: Manifest = serde_json::from_value(value).unwrap();
        assert!(privileged_components_match(&root_changed, &installed).is_err());
    }

    #[test]
    fn runtime_identity_reports_compiled_release() {
        let output = execute(&["runtime".to_owned(), "identity".to_owned()]).unwrap();
        let value: Value = serde_json::from_str(&output).unwrap();
        assert_eq!(value["sourceCommit"], env!("BEZ_SOURCE_COMMIT"));
        assert_ne!(value["version"], "0.1.0");
    }
}

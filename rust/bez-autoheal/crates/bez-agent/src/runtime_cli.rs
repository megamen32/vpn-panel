//! Native desktop lifecycle and verified complete-client updates.
#[cfg(not(windows))]
mod macos_services;
mod root_code;
#[cfg(windows)]
mod windows;
use crate::native_cli::{self, Error, Result};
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
    let key = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    Ok(std::env::var_os(key).ok_or("user home is missing")?.into())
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
        Ok(home()?.join(".local/lib/bez-rust"))
    }
}
fn platform_required() -> Result<()> {
    if !cfg!(any(target_os = "macos", windows)) {
        return Err("native desktop service lifecycle requires macOS or Windows".into());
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
    // Install/recover already hold this operation lock through their native
    // consumer transaction. Direct GUI commands must use the same exclusion.
    #[cfg(not(windows))]
    let _gui_lock = if gui_service_mutation(&p) {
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
            platform_required()?;stop_latch()?;
            install(Path::new(directory),if *expected=="none"{None}else{Some(*expected)})
        }
        ["runtime","bootstrap",directory]=>bootstrap(Path::new(directory)),
        #[cfg(windows)]
        ["runtime","bootstrap",directory,"--no-desktop"]=>windows::bootstrap(Path::new(directory),false),
        ["runtime","recover"]=>{
            platform_required()?;
            let recovered=recover_runtime()?;
            Ok(format!("{}\n",json!({"recovered":recovered})))
        }
        #[cfg(not(windows))]
        ["runtime","recover-guarded",previous,interrupted]=>{
            platform_required()?;
            let recovered=recover_guarded_runtime(previous,interrupted)?;
            Ok(format!("{}\n",json!({"recovered":recovered})))
        }
        ["runtime","start"]=>{
            platform_required()?;ensure_service(WEB_LABEL,true)?;wait_web(None,Duration::from_secs(15))?;
            ensure_service(TRAY_LABEL,true)?;
            #[cfg(windows)] native_cli::resume_requested_connection()?;
            ensure_service(UPDATE_LABEL,false)?;
            Ok("Bez: desktop services started\n".into())
        }
        ["runtime","stop"]=>{
            platform_required()?;for label in [UPDATE_LABEL,TRAY_LABEL,WEB_LABEL]{stop_service(label)?;}
            Ok("Bez: desktop services stopped\n".into())
        }
        #[cfg(windows)]
        ["auto-update","watch"]=>windows::watch_updates(),
        #[cfg(windows)]
        ["auto-update","migration-status"]=>windows::updater_migration_status(),
        ["setup-privileges"]=>authorize_components(),
        ["web"]=>{
            platform_required()?;ensure_service(WEB_LABEL,true)?;
            wait_web(None,Duration::from_secs(12))?;
            #[cfg(windows)] {ensure_service(TRAY_LABEL,true)?;windows::open_dashboard()?;}
            #[cfg(not(windows))] checked("/usr/bin/open",&["http://127.0.0.1:28110/"],None,5)?;
            Ok("Bez: http://127.0.0.1:28110/\n".into())
        }
        ["tray"]|["tray","start"]=>{
            platform_required()?;ensure_service(WEB_LABEL,true)?;wait_web(None,Duration::from_secs(12))?;
            ensure_service(TRAY_LABEL,true)?;Ok("Bez: значок в строке меню включён\n".into())
        }
        ["tray","stop"]=>{
            platform_required()?;stop_service(TRAY_LABEL)?;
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
            #[cfg(not(windows))] {
                let r=run_launch(&["kickstart",&job(UPDATE_LABEL)?],5)?;
                if r.status!=0{return Err("cannot start native updater".into());}
            }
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
#[cfg(not(windows))]
fn gui_service_mutation(parts: &[&str]) -> bool {
    matches!(
        parts,
        ["runtime", "start" | "stop"] | ["web"] | ["tray"] | ["tray", "start" | "stop"]
    )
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
const ROOT_COMPONENTS: [&str; 2] = ["bez-native-xray", "bez-native-dns"];
const PACKAGE_REQUIRED: &str = "системные компоненты этой сборки требуют актуального пакета Bez; установите пакет перед обновлением клиента";
const ROOT_PACKAGE: &str = "/Library/Application Support/BezVPN/runtime";

/// Checks that a candidate runtime in `candidate` carries the same root
/// programs as the installed package. Root components run from the package,
/// so a user-only update must not claim newer privileged code; a rebuild of
/// unchanged sources is the same program and needs no new package.
pub(crate) fn verify_privileged_runtime(manifest: &Manifest, candidate: &Path) -> Result<()> {
    if !cfg!(target_os = "macos") {
        return Ok(());
    }
    let package = Path::new(ROOT_PACKAGE);
    trusted_packaged_file(&package.join(runtime_update::MANIFEST))?;
    let installed = runtime_update::read_manifest(package)?;
    ROOT_COMPONENTS
        .iter()
        .try_for_each(|name| trusted_packaged_file(&package.join(name)))?;
    changed_root_components(manifest, &installed)
        .and_then(|changed| {
            changed.into_iter().try_for_each(|name| {
                same_root_program(manifest, candidate, &installed, package, name)
            })
        })
        .map_err(|error| refused_for(&installed, error))?;
    // Read the files again against the root-owned package receipt before changing
    // user consumers. Every compared program was checked against `installed`, so
    // the decision holds only while that same package is still in place.
    same_package(&installed, &runtime_update::verify_bundle(package)?)
}
/// The package read at the start of a check must still be the one in place at
/// its end; programs from two packages never add up to one approval.
fn same_package(compared: &Manifest, present: &Manifest) -> Result<()> {
    if compared == present {
        Ok(())
    } else {
        Err("пакет Bez сменился во время проверки обновления; повторите обновление".into())
    }
}
/// Root components whose recorded file differs from the package. A different
/// platform or a missing component always needs the package.
fn changed_root_components(
    candidate: &Manifest,
    installed: &Manifest,
) -> Result<Vec<&'static str>> {
    if candidate.platform != installed.platform {
        return Err(PACKAGE_REQUIRED.into());
    }
    ROOT_COMPONENTS
        .iter()
        .map(|name| {
            let expected = candidate
                .artifacts
                .get(*name)
                .ok_or("native root artifact is absent")?;
            let packaged = installed
                .artifacts
                .get(*name)
                .ok_or("packaged root artifact is absent")?;
            Ok((*name, expected != packaged))
        })
        .collect::<Result<Vec<_>>>()
        .map(|all| {
            all.into_iter()
                .filter(|(_, changed)| *changed)
                .map(|(name, _)| name)
                .collect()
        })
}
fn same_root_program(
    manifest: &Manifest,
    candidate: &Path,
    installed: &Manifest,
    package: &Path,
    name: &str,
) -> Result<()> {
    const MAX_ROOT_BYTES: u64 = 128 << 20;
    let candidate_bytes = read_small(
        &runtime_update::artifact_path(candidate, name),
        MAX_ROOT_BYTES,
    )?;
    let recorded = manifest
        .artifacts
        .get(name)
        .ok_or("native root artifact is absent")?;
    if runtime_update::hash_bytes(&candidate_bytes) != recorded.sha256 {
        return Err(format!("runtime artifact verification failed: {name}").into());
    }
    let packaged_bytes = read_small(&package.join(name), MAX_ROOT_BYTES)?;
    let packaged = installed
        .artifacts
        .get(name)
        .ok_or("packaged root artifact is absent")?;
    if runtime_update::hash_bytes(&packaged_bytes) != packaged.sha256 {
        return Err("пакет Bez сменился во время проверки обновления; повторите обновление".into());
    }
    if root_code::same_program(&candidate_bytes, &packaged_bytes) {
        Ok(())
    } else {
        Err(PACKAGE_REQUIRED.into())
    }
}
/// Before downloading an update: reject a platform change at once, and skip a
/// release whose root programs were already found to differ from the package.
/// The install compares the downloaded files.
fn precheck_privileged_runtime(manifest: &Manifest, refusal: &Value) -> Result<()> {
    if !cfg!(target_os = "macos") {
        return Ok(());
    }
    let installed = runtime_update::read_manifest(Path::new(ROOT_PACKAGE))?;
    let changed =
        changed_root_components(manifest, &installed).map_err(|e| refused_for(&installed, e))?;
    if !changed.is_empty() && package_requirement_known(refusal, manifest, &installed) {
        return Err(package_refusal(&installed));
    }
    Ok(())
}
/// A refusal names the package its programs were compared with, so the record
/// kept for the next attempt is the package of that comparison, not whatever
/// package is installed when the record is written. Two builds of one revision
/// differ in their programs, so both sides are identified by their whole
/// receipt, not by the source commit alone.
#[derive(Debug)]
struct PackageRefusal {
    commit: String,
    receipt: String,
}
impl std::fmt::Display for PackageRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{PACKAGE_REQUIRED} (пакет {})", self.commit)
    }
}
impl std::error::Error for PackageRefusal {}
fn receipt_digest(manifest: &Manifest) -> String {
    runtime_update::hash_bytes(&serde_json::to_vec(manifest).unwrap_or_default())
}
fn package_refusal(installed: &Manifest) -> Error {
    Box::new(PackageRefusal {
        commit: installed.source_commit.clone(),
        receipt: receipt_digest(installed),
    })
}
fn refused_for(installed: &Manifest, error: Error) -> Error {
    if error.to_string() == PACKAGE_REQUIRED {
        package_refusal(installed)
    } else {
        error
    }
}
/// The refused release and the package it was compared with live in their own
/// file, so a later check or a failed manifest fetch does not forget them.
const PACKAGE_REFUSAL_FILE: &str = "runtime-package-refusal.json";
fn refusal_record(release: &Manifest, package: &str) -> Value {
    json!({"schema":2,"release":receipt_digest(release),"package":package})
}
fn package_requirement_known(refusal: &Value, manifest: &Manifest, installed: &Manifest) -> bool {
    *refusal == refusal_record(manifest, &receipt_digest(installed))
}
fn read_package_refusal() -> Value {
    native_cli::state_dir()
        .ok()
        .and_then(|root| read_small(&root.join(PACKAGE_REFUSAL_FILE), 4 * 1024).ok())
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or(Value::Null)
}
fn remember_package_refusal(release: &Manifest, refusal: &PackageRefusal) -> Result<()> {
    write_private(
        &native_cli::state_dir()?.join(PACKAGE_REFUSAL_FILE),
        &serde_json::to_vec(&refusal_record(release, &refusal.receipt))?,
    )
}

fn authorize_components() -> Result<String> {
    #[cfg(windows)]
    {
        return Err(
            "Windows requests network privileges when the selected network mode needs them".into(),
        );
    }
    #[cfg(not(windows))]
    {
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
#[cfg(not(windows))]
fn loaded(label: &str) -> Result<bool> {
    Ok(run_launch(&["print", &job(label)?], 4)?.status == 0)
}
#[cfg(windows)]
fn loaded(label: &str) -> Result<bool> {
    windows::service_loaded(label)
}
#[cfg(windows)]
fn stop_service(label: &str) -> Result<()> {
    windows::stop_service(label)
}
#[cfg(not(windows))]
fn stop_service(label: &str) -> Result<()> {
    if loaded(label)? && run_launch(&["bootout", &job(label)?], 8)?.status != 0 {
        return Err("cannot stop native desktop service".into());
    }
    Ok(())
}
pub(crate) fn browser_host_binary() -> Result<PathBuf> {
    let root = runtime_root()?;
    if runtime_update::current_directory(&root)?.is_none() {
        return Err("install the stable Bez runtime before browser registration".into());
    }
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
        #[cfg(windows)]
        {
            return Ok(runtime_update::artifact_path(&directory, name));
        }
        #[cfg(not(windows))]
        {
            let _ = directory;
            return Ok(root.join("current").join(name));
        }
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
#[cfg(not(windows))]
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
#[cfg(windows)]
fn ensure_service(label: &str, enable: bool) -> Result<()> {
    windows::ensure_service(label, enable)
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
    #[cfg(any(target_os = "macos", windows))]
    let mut consumers = native_cli::capture_runtime_consumers()?;
    Ok(runtime_update::recover_interrupted_with(
        &runtime_root()?,
        || {
            (|| -> Result<()> {
                #[cfg(any(target_os = "macos", windows))]
                native_cli::reload_runtime_consumers(&mut consumers)?;
                if cfg!(any(target_os = "macos", windows)) {
                    reload_loaded_services()?;
                }
                Ok(())
            })()
            .map_err(|error| error.to_string())
        },
    )?)
}
#[cfg(not(windows))]
fn recover_guarded_runtime(previous: &str, interrupted: &str) -> Result<bool> {
    stop_latch()?;
    let _desktop = native_cli::desktop_operation_lock()?;
    stop_latch()?;
    #[cfg(target_os = "macos")]
    let mut consumers = native_cli::capture_runtime_consumers()?;
    Ok(runtime_update::recover_expected_interrupted_with(
        &runtime_root()?,
        previous,
        interrupted,
        |_verified_previous| {
            (|| -> Result<()> {
                stop_latch()?;
                #[cfg(target_os = "macos")]
                native_cli::reload_runtime_consumers(&mut consumers)?;
                stop_latch()?;
                reload_loaded_services()?;
                stop_latch()?;
                Ok(())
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
fn install(directory: &Path, expected: Option<&str>) -> Result<String> {
    install_with_start(directory, expected, false)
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
#[cfg_attr(not(any(target_os = "macos", windows)), allow(dead_code))]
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
) -> Result<String> {
    native_cli::client_configuration()?;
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
    #[cfg(any(target_os = "macos", windows))]
    let mut consumers = native_cli::capture_runtime_consumers()?;
    #[cfg(any(target_os = "macos", windows))]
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
            return Err("native Xray still runs another build of this revision from its slot; reconnect or repair Bez before installing".into());
        }
    }
    let mut backups = capture_services()?;
    let web_was_loaded = backups[0].loaded || start_services;
    let tray_was_loaded = backups[1].loaded || start_services;
    let mut consumers_touched = false;
    let result = runtime_update::install_bundle(&runtime_root()?, directory, expected, |path| {
        (|| -> Result<()> {
            verify_identity(path, &manifest)?;
            consumers_touched = web_was_loaded || tray_was_loaded;
            #[cfg(any(target_os = "macos", windows))]
            {
                consumers_touched = true;
                native_cli::reload_runtime_consumers(&mut consumers)?;
            }
            if web_was_loaded {
                reload_transaction_service(&mut backups, WEB_LABEL)?;
                wait_web(Some(&manifest.source_commit), Duration::from_secs(15))?;
            }
            if tray_was_loaded {
                let started = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis() as u64;
                reload_transaction_service(&mut backups, TRAY_LABEL)?;
                wait_native_tray(
                    started,
                    Duration::from_secs(10),
                    Duration::from_millis(150),
                    || {
                        checked(
                            &runtime_update::artifact_path(path, "bez-tray").to_string_lossy(),
                            &["--inspect"],
                            None,
                            3,
                        )
                    },
                )?;
            }
            if start_services {
                #[cfg(windows)]
                let output = windows::launcher_identity()?;
                #[cfg(not(windows))]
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
            let mut failures = vec![error];
            #[cfg(any(target_os = "macos", windows))]
            if let Err(restore) = native_cli::restore_runtime_consumers(&mut consumers) {
                failures.push(format!("restored proxy restart failed: {restore}"));
            }
            // Restore the previous UI even if a STOP or native consumer failure
            // prevents restarting the core. Never leave the candidate API alive
            // merely because an earlier rollback step reported an error.
            if let Err(restore) = restore_services(&backups) {
                failures.push(format!("restored service restart failed: {restore}"));
            }
            Err(failures.join("; ").into())
        }
    }
}
#[cfg(not(windows))]
type ServiceBackup = macos_services::Backup;
#[cfg(windows)]
#[derive(Clone)]
struct ServiceBackup {
    label: &'static str,
    bytes: Option<Vec<u8>>,
    loaded: bool,
    disabled: bool,
}
#[cfg(not(windows))]
fn capture_services() -> Result<Vec<ServiceBackup>> {
    macos_services::capture()
}
#[cfg(not(windows))]
fn restore_services(backups: &[ServiceBackup]) -> Result<()> {
    macos_services::restore(backups)
}
#[cfg(not(windows))]
fn reload_transaction_service(backups: &mut [ServiceBackup], label: &'static str) -> Result<()> {
    macos_services::reload(backups, label)
}
#[cfg(windows)]
fn reload_transaction_service(_backups: &mut [ServiceBackup], label: &'static str) -> Result<()> {
    reload_service(label)
}
#[cfg(windows)]
fn capture_services() -> Result<Vec<ServiceBackup>> {
    windows::capture_services()
}
#[cfg(windows)]
fn restore_services(backups: &[ServiceBackup]) -> Result<()> {
    windows::restore_services(backups)
}
#[cfg(unix)]
fn bootstrap(directory: &Path) -> Result<String> {
    use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
    platform_required()?;
    stop_latch()?;
    native_cli::client_configuration()?;
    let manifest = runtime_update::verify_bundle(directory)?;
    verify_identity(directory, &manifest)?;
    verify_privileged_runtime(&manifest, directory)?;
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
        File::open(parent)?.sync_all()?;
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
    // A worker can still execute the previous immutable binary immediately
    // after a successful activation. Report the accepted store, not that image.
    let installed = runtime_update::current_manifest(&runtime_root()?)?;
    status["currentVersion"] = json!(installed
        .as_ref()
        .map_or(env!("BEZ_RELEASE_VERSION"), |m| m.version.as_str()));
    status["sourceCommit"] = json!(installed
        .as_ref()
        .map_or(env!("BEZ_SOURCE_COMMIT"), |m| m.source_commit.as_str()));
    refresh_update_available(&mut status);
    status["autoUpdateEnabled"] = json!(update_enabled()?);
    if status.get("state").is_none() {
        status["state"] = json!("idle");
    }
    #[cfg(target_os = "macos")]
    {
        let path = root.join("runtime-consumer-status.json");
        match read_small(&path, 16 * 1024) {
            Ok(bytes) => {
                merge_runtime_consumer_status(&mut status, &serde_json::from_slice(&bytes)?)?
            }
            Err(_) if !path.exists() => (),
            Err(error) => return Err(error),
        }
    }
    Ok(status)
}
#[cfg(any(target_os = "macos", test))]
fn merge_runtime_consumer_status(status: &mut Value, consumers: &Value) -> Result<()> {
    if consumers["schema"] != "bez.runtime.consumers.v1" {
        return Err("invalid runtime consumer receipt".into());
    }
    if consumers["sourceCommit"] != status["sourceCommit"] {
        return Ok(());
    }
    status["consumerState"] = consumers["state"].clone();
    match consumers["state"].as_str() {
        Some("ready") => (),
        Some("pending") => {
            if status["state"] != "error" {
                status["state"] = json!("updating");
            }
        }
        Some("error" | "paused") => {
            status["state"] = json!("error");
            status["error"] = json!(consumers["error"]
                .as_str()
                .ok_or("consumer failure receipt has no reason")?);
        }
        _ => return Err("invalid runtime consumer receipt state".into()),
    }
    Ok(())
}
fn release_update_available(
    current_version: &str,
    current_source: &str,
    latest_version: &str,
    latest_source: &str,
) -> bool {
    let (Ok(current), Ok(latest)) = (
        bez_platform::persistence::Version::parse(current_version),
        bez_platform::persistence::Version::parse(latest_version),
    ) else {
        return false;
    };
    !current_source.is_empty()
        && !latest_source.is_empty()
        && latest_source != current_source
        && latest >= current
}
fn refresh_update_available(status: &mut Value) {
    let available = match (
        status["currentVersion"].as_str(),
        status["sourceCommit"].as_str(),
        status["latestVersion"].as_str(),
        status["latestSourceCommit"].as_str(),
    ) {
        (
            Some(current_version),
            Some(current_source),
            Some(latest_version),
            Some(latest_source),
        ) => release_update_available(
            current_version,
            current_source,
            latest_version,
            latest_source,
        ),
        _ => false,
    };
    status["updateAvailable"] = json!(available);
}
fn validate_update_version(offered: &str, executing: &str, installed: Option<&str>) -> Result<()> {
    let offered = bez_platform::persistence::Version::parse(offered)?;
    let executing = bez_platform::persistence::Version::parse(executing)?;
    let installed = installed
        .map(bez_platform::persistence::Version::parse)
        .transpose()?;
    if offered < executing || installed.is_some_and(|version| offered < version) {
        return Err("server offered older native client version".into());
    }
    Ok(())
}

fn utc_timestamp(seconds: u64) -> String {
    // Gregorian civil date from Unix days; keeps update receipts portable.
    let days = (seconds / 86_400) as i64 + 719468;
    let era = days / 146097;
    let doe = days - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let month_part = (5 * doy + 2) / 153;
    let day = doy - (153 * month_part + 2) / 5 + 1;
    let month = month_part + if month_part < 10 { 3 } else { -9 };
    let year = year + i64::from(month <= 2);
    let time = seconds % 86_400;
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        time / 3600,
        time / 60 % 60,
        time % 60
    )
}
fn set_release_status(status: &mut Value, latest: Option<&Manifest>) {
    status["latestVersion"] = json!(latest.map(|m| m.version.as_str()));
    status["latestSourceCommit"] = json!(latest.map(|m| m.source_commit.as_str()));
    refresh_update_available(status);
}
fn save_update(state: &str, latest: Option<&Manifest>, error: Option<String>) -> Result<()> {
    let mut status = update_status()?;
    status["state"] = json!(state);
    set_release_status(&mut status, latest);
    status["workerPid"] = if matches!(state, "checking" | "updating") {
        json!(std::process::id())
    } else {
        Value::Null
    };
    status["error"] = json!(error);
    status["checkedAt"] = json!(utc_timestamp(
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs()
    ));
    write_private(
        &native_cli::state_dir()?.join("cli-update-status.json"),
        &serde_json::to_vec(&status)?,
    )
}
#[cfg(any(target_os = "macos", all(test, unix)))]
pub(crate) fn complete_consumer_adoption(manifest: &Manifest, observed: &Value) -> Result<()> {
    let path = native_cli::state_dir()?.join("cli-update-status.json");
    let current: Value = serde_json::from_slice(&read_small(&path, 16 * 1024)?)?;
    if consumer_completion_matches(&current, observed, &manifest.source_commit) {
        save_update("updated", Some(manifest), None)?;
    }
    Ok(())
}
#[cfg(any(target_os = "macos", all(test, unix)))]
fn consumer_completion_matches(current: &Value, observed: &Value, source: &str) -> bool {
    current == observed
        && current["latestSourceCommit"].as_str() == Some(source)
        && matches!(current["state"].as_str(), Some("checking" | "updating"))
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
fn fetch_manifest(installed: Option<&Manifest>) -> Result<Manifest> {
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
    validate_update_version(
        &manifest.version,
        env!("BEZ_RELEASE_VERSION"),
        installed.map(|m| m.version.as_str()),
    )?;
    Ok(manifest)
}
fn check_update() -> Result<String> {
    recover_pending_runtime()?;
    let installed = runtime_update::current_manifest(&runtime_root()?)?;
    let installed_commit = installed
        .as_ref()
        .map_or(env!("BEZ_SOURCE_COMMIT"), |m| m.source_commit.as_str());
    save_update("checking", None, None)?;
    match fetch_manifest(installed.as_ref()) {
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
    let refusal = read_package_refusal();
    save_update("checking", None, None)?;
    let mut latest = None;
    let result = (|| -> Result<String> {
        let current = runtime_update::current_manifest(&runtime_root()?)?;
        let installed_commit = current
            .as_ref()
            .map_or(env!("BEZ_SOURCE_COMMIT"), |m| m.source_commit.as_str());
        let manifest = fetch_manifest(current.as_ref())?;
        latest = Some(manifest.clone());
        if manifest.source_commit == installed_commit {
            save_update("checked", Some(&manifest), None)?;
            return Ok(format!("bez: актуальная версия {}\n", manifest.version));
        }
        // The small authenticated manifest already identifies both privileged
        // helpers. Reject a known macOS package change before downloading any
        // binaries; the final install compares the root programs themselves.
        precheck_privileged_runtime(&manifest, &refusal)?;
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
                let path = runtime_update::artifact_path(&stage, name);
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
        if let (Some(release), Some(refusal)) =
            (latest.as_ref(), error.downcast_ref::<PackageRefusal>())
        {
            let _ = remember_package_refusal(release, refusal);
        }
        let _ = save_update("error", latest.as_ref(), Some(error.to_string()));
    }
    result
}
#[cfg(test)]
mod tests {
    #[cfg(not(windows))]
    #[test]
    fn gui_mutation_lock_covers_direct_writers_without_nested_install_lock() {
        for parts in [
            vec!["runtime", "start"],
            vec!["runtime", "stop"],
            vec!["web"],
            vec!["tray"],
            vec!["tray", "start"],
            vec!["tray", "stop"],
        ] {
            assert!(gui_service_mutation(&parts), "{parts:?}");
        }
        for parts in [
            vec!["runtime", "install", "/bundle", "--expected", "old"],
            vec!["runtime", "bootstrap", "/bundle"],
            vec!["runtime", "recover"],
            vec!["runtime", "verify"],
            vec!["tray", "status"],
            vec!["auto-update", "run"],
        ] {
            assert!(!gui_service_mutation(&parts), "{parts:?}");
        }
    }
    #[cfg(unix)]
    #[test]
    fn legacy_updated_status_completion_preserves_a_newer_update_attempt() {
        let observed =
            json!({"state":"updating","workerPid":42,"latestSourceCommit":"h","checkedAt":"old"});
        assert!(consumer_completion_matches(&observed, &observed, "h"));
        for current in [
            json!({"state":"error","workerPid":null,"latestSourceCommit":"i","error":"newer update failed"}),
            json!({"state":"updating","workerPid":43,"latestSourceCommit":"i","checkedAt":"new"}),
            json!({"state":"updated","workerPid":null,"latestSourceCommit":"h"}),
        ] {
            assert!(!consumer_completion_matches(&current, &observed, "h"));
        }
        assert!(!consumer_completion_matches(&observed, &observed, "other"));
    }

    #[test]
    fn legacy_updated_status_cannot_mask_pending_or_failed_native_consumers() {
        let base = json!({"sourceCommit":"accepted", "state":"updated", "error":null});
        let mut status = base.clone();
        merge_runtime_consumer_status(&mut status, &json!({"schema":"bez.runtime.consumers.v1","sourceCommit":"accepted","state":"pending","error":null})).unwrap();
        assert_eq!(status["state"], "updating");
        assert_eq!(status["consumerState"], "pending");
        for state in ["error", "paused"] {
            let mut status = base.clone();
            merge_runtime_consumer_status(&mut status, &json!({"schema":"bez.runtime.consumers.v1","sourceCommit":"accepted","state":state,"error":"old consumer restored"})).unwrap();
            assert_eq!(status["state"], "error");
            assert_eq!(status["error"], "old consumer restored");
        }
        let mut status = base.clone();
        merge_runtime_consumer_status(&mut status, &json!({"schema":"bez.runtime.consumers.v1","sourceCommit":"rolled-back-candidate","state":"error","error":"obsolete"})).unwrap();
        assert_eq!(status, base);
        let mut failed = json!({"sourceCommit":"accepted","state":"error","error":"tray rejected"});
        merge_runtime_consumer_status(&mut failed, &json!({"schema":"bez.runtime.consumers.v1","sourceCommit":"accepted","state":"pending","error":null})).unwrap();
        assert_eq!(failed["error"], "tray rejected");
        assert_eq!(failed["state"], "error");
    }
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
            "observedAtMs":observed,"renderer":tray_renderer(),"nativeIconRegistered":true,"apiConnected":true})
    }
    #[test]
    fn native_tray_readiness_retries_inspect_and_parse_errors_before_fresh_receipt() {
        let mut hidden = ready_tray_receipt(1001);
        hidden[if cfg!(windows) {
            "nativeIconRegistered"
        } else {
            "buttonWindowVisible"
        }] = json!(false);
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
        hidden[if cfg!(windows) {
            "nativeIconRegistered"
        } else {
            "buttonWindowVisible"
        }] = json!(false);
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
        assert!(changed_root_components(&client_only, &installed)
            .unwrap()
            .is_empty());
        value["artifacts"]["bez-native-dns"]["sha256"] = json!("c".repeat(64));
        let root_changed: Manifest = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(
            changed_root_components(&root_changed, &installed).unwrap(),
            vec!["bez-native-dns"]
        );
        value["platform"] = json!("macos-x64");
        let other_platform: Manifest = serde_json::from_value(value).unwrap();
        assert!(changed_root_components(&other_platform, &installed).is_err());
    }

    #[test]
    fn a_release_already_refused_for_its_root_programs_is_not_downloaded_again() {
        let artifact = json!({"sha256":"a".repeat(64),"bytes":10});
        let manifest: Manifest = serde_json::from_value(json!({"schema":"bez.runtime.v1",
            "sourceCommit":"b".repeat(40),"version":"1.4.2","platform":"macos-arm64",
            "artifacts":{"bez":artifact.clone(),"bez-tray":artifact.clone(),
                "bez-native-xray":artifact.clone(),"bez-native-dns":artifact}}))
        .unwrap();
        let package = |commit: char| -> Manifest {
            let mut value = serde_json::to_value(&manifest).unwrap();
            value["sourceCommit"] = json!(commit.to_string().repeat(40));
            serde_json::from_value(value).unwrap()
        };
        let (old, new) = (package('d'), package('e'));
        // The record names the package of the failed comparison, carried by the
        // refusal itself, even if another package is installed by then.
        let refusal = package_refusal(&old);
        let compared = refusal.downcast_ref::<PackageRefusal>().unwrap();
        assert!(refusal.to_string().contains(PACKAGE_REQUIRED));
        let refused = refusal_record(&manifest, &compared.receipt);
        assert!(package_requirement_known(&refused, &manifest, &old));
        assert!(!package_requirement_known(&refused, &manifest, &new));
        let other_release = refusal_record(&package('c'), &receipt_digest(&old));
        assert!(!package_requirement_known(&other_release, &manifest, &old));
        // Another build of the same package revision, or of the same release
        // revision, is compared again rather than matched by its commit.
        let rebuilt = |of: &Manifest| -> Manifest {
            let mut value = serde_json::to_value(of).unwrap();
            value["artifacts"]["bez-native-xray"]["sha256"] = json!("f".repeat(64));
            serde_json::from_value(value).unwrap()
        };
        assert!(!package_requirement_known(
            &refused,
            &manifest,
            &rebuilt(&old)
        ));
        assert!(!package_requirement_known(
            &refused,
            &rebuilt(&manifest),
            &old
        ));
        // A record written by an earlier client, keyed by commits only, is ignored.
        let legacy = json!({"release":manifest.source_commit,"package":old.source_commit});
        assert!(!package_requirement_known(&legacy, &manifest, &old));
        // A check or a failed fetch writes the update status, never this record.
        assert!(!package_requirement_known(&Value::Null, &manifest, &old));
    }

    #[test]
    fn a_slot_a_native_job_still_runs_from_is_not_replaced() {
        let build = |sha: char| -> Manifest {
            let artifact = json!({"sha256":sha.to_string().repeat(64),"bytes":10});
            serde_json::from_value(json!({"schema":"bez.runtime.v1",
                "sourceCommit":"e".repeat(40),"version":"1.4.2",
                "platform":"macos-arm64","artifacts":{"bez":artifact.clone(),
                "bez-tray":artifact.clone(),"bez-native-xray":artifact.clone(),
                "bez-native-dns":artifact}}))
            .unwrap()
        };
        let (package, other) = (build('p'), build('u'));
        let slot = Path::new("/store/releases/eee-macos-arm64");
        let inside = slot.join("bez-native-xray");
        let elsewhere = Path::new("/store/releases/ddd-macos-arm64/bez-native-xray");
        assert!(slot_held_by_other_build(
            Some(&inside),
            slot,
            Some(&other),
            &package
        ));
        assert!(!slot_held_by_other_build(
            Some(&inside),
            slot,
            Some(&package),
            &package
        ));
        assert!(!slot_held_by_other_build(
            Some(elsewhere),
            slot,
            Some(&other),
            &package
        ));
        assert!(!slot_held_by_other_build(
            None,
            slot,
            Some(&other),
            &package
        ));
        assert!(!slot_held_by_other_build(
            Some(&inside),
            slot,
            None,
            &package
        ));
    }
    #[test]
    fn a_current_build_of_the_same_revision_is_kept_only_when_it_passes() {
        let build = |commit: char, sha: char| -> Manifest {
            let artifact = json!({"sha256":sha.to_string().repeat(64),"bytes":10});
            serde_json::from_value(json!({"schema":"bez.runtime.v1",
                "sourceCommit":commit.to_string().repeat(40),"version":"1.4.2",
                "platform":"macos-arm64","artifacts":{"bez":artifact.clone(),
                "bez-tray":artifact.clone(),"bez-native-xray":artifact.clone(),
                "bez-native-dns":artifact}}))
            .unwrap()
        };
        let package = build('e', 'p');
        let dir = PathBuf::from("/store/releases/current");
        let current = |m: Manifest| Some((dir.clone(), m));
        let yes = |_: &Path, _: &Manifest| true;
        let no = |_: &Path, _: &Manifest| false;
        assert_eq!(
            same_revision_release(&package, current(build('e', 'u')), yes),
            Some(dir.clone())
        );
        // A build that fails the checks, the same build, another revision or no
        // release at all leaves the package to install as usual.
        assert_eq!(
            same_revision_release(&package, current(build('e', 'u')), no),
            None
        );
        assert_eq!(
            same_revision_release(&package, current(build('e', 'p')), yes),
            None
        );
        assert_eq!(
            same_revision_release(&package, current(build('d', 'u')), yes),
            None
        );
        assert_eq!(same_revision_release(&package, None, yes), None);
        // Non-macOS installers must never report success for a different build.
        for platform in ["windows-x64", "windows-arm64"] {
            let windows = |commit, sha| Manifest {
                platform: platform.into(),
                ..build(commit, sha)
            };
            assert_eq!(
                same_revision_release(&windows('e', 'p'), current(windows('e', 'u')), yes),
                None
            );
        }
    }

    #[test]
    fn root_programs_from_two_packages_never_add_up_to_one_approval() {
        let artifact = json!({"sha256":"a".repeat(64),"bytes":10});
        let compared: Manifest = serde_json::from_value(json!({"schema":"bez.runtime.v1",
            "sourceCommit":"d".repeat(40),"version":"1.4.1","platform":"macos-arm64",
            "artifacts":{"bez":artifact.clone(),"bez-tray":artifact.clone(),
                "bez-native-xray":artifact.clone(),"bez-native-dns":artifact}}))
        .unwrap();
        assert!(same_package(&compared, &compared.clone()).is_ok());
        let mut value = serde_json::to_value(&compared).unwrap();
        value["artifacts"]["bez-native-dns"]["sha256"] = json!("f".repeat(64));
        let replaced: Manifest = serde_json::from_value(value).unwrap();
        assert!(same_package(&compared, &replaced).is_err());
    }

    #[test]
    fn update_receipt_compares_latest_to_the_installed_runtime_not_the_old_worker() {
        let artifact = json!({"sha256":"a".repeat(64),"bytes":10});
        let latest: Manifest = serde_json::from_value(json!({"schema":"bez.runtime.v1",
            "sourceCommit":"b".repeat(40),"version":"1.4.1","platform":"windows-x64",
            "artifacts":{"bez":artifact.clone(),"bez-tray":artifact.clone(),
                "bez-native-xray":artifact.clone(),"bez-native-dns":artifact}}))
        .unwrap();
        let mut receipt = json!({"currentVersion":"1.4.1","sourceCommit":"a".repeat(40)});
        set_release_status(&mut receipt, Some(&latest));
        assert_eq!(receipt["updateAvailable"], true);
        receipt["sourceCommit"] = json!(latest.source_commit);
        set_release_status(&mut receipt, Some(&latest));
        assert_eq!(receipt["updateAvailable"], false);
        assert_eq!(receipt["latestVersion"], "1.4.1");
    }

    #[test]
    fn stale_update_metadata_never_offers_an_older_version() {
        let mut status = json!({
            "currentVersion":"1.4.1", "sourceCommit":"c".repeat(40),
            "latestVersion":"1.4.0", "latestSourceCommit":"b".repeat(40),
            "updateAvailable":true,
        });
        refresh_update_available(&mut status);
        assert_eq!(status["updateAvailable"], false);
        assert_eq!(status["latestVersion"], "1.4.0");
        status["latestVersion"] = json!("invalid");
        refresh_update_available(&mut status);
        assert_eq!(status["updateAvailable"], false);
    }

    #[test]
    fn older_update_worker_cannot_downgrade_the_installed_runtime() {
        let error = validate_update_version("1.4.0", "1.4.0", Some("1.4.1"))
            .unwrap_err()
            .to_string();
        assert!(error.contains("older native client version"), "{error}");
        assert!(validate_update_version("1.4.0", "1.4.1", Some("1.4.0")).is_err());
        assert!(validate_update_version("1.4.1", "1.4.0", Some("invalid")).is_err());
    }

    #[test]
    fn equal_version_source_changes_remain_update_candidates() {
        let mut status = json!({
            "currentVersion":"1.4.1", "sourceCommit":"b".repeat(40),
            "latestVersion":"1.4.1", "latestSourceCommit":"d".repeat(40),
        });
        refresh_update_available(&mut status);
        assert_eq!(status["updateAvailable"], true);
        assert!(validate_update_version("1.4.1", "1.4.0", Some("1.4.1")).is_ok());
        status["sourceCommit"] = json!("d".repeat(40));
        refresh_update_available(&mut status);
        assert_eq!(status["updateAvailable"], false);
        status["latestVersion"] = json!("1.4.2");
        refresh_update_available(&mut status);
        assert_eq!(status["updateAvailable"], false);
        status["latestSourceCommit"] = json!("e".repeat(40));
        refresh_update_available(&mut status);
        assert_eq!(status["updateAvailable"], true);
    }

    #[test]
    fn runtime_identity_reports_compiled_release() {
        let output = execute(&["runtime".to_owned(), "identity".to_owned()]).unwrap();
        let value: Value = serde_json::from_str(&output).unwrap();
        assert_eq!(value["sourceCommit"], env!("BEZ_SOURCE_COMMIT"));
        assert_ne!(value["version"], "0.1.0");
    }
    #[test]
    fn update_receipts_use_the_same_utc_clock_on_every_platform() {
        assert_eq!(utc_timestamp(0), "1970-01-01T00:00:00Z");
        assert_eq!(utc_timestamp(951782400), "2000-02-29T00:00:00Z");
        assert_eq!(utc_timestamp(1796819814), "2026-12-09T12:36:54Z");
    }
}

#[cfg(any(windows, test))]
mod legacy_updater;

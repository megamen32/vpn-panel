#[path = "fallback.rs"]
mod fallback;
#[path = "health.rs"]
mod health;
#[path = "hosts.rs"]
mod hosts;
#[path = "server.rs"]
mod server;
#[cfg(target_os = "macos")]
#[path = "settings.rs"]
mod settings;
#[path = "smart.rs"]
mod smart;
#[path = "switch.rs"]
mod switch;
#[path = "tailscale.rs"]
mod tailscale;
#[path = "voice.rs"]
mod voice;
use super::model::{
    primary_dns_applied, restore_managed_hosts, split_managed_hosts, valid_service, HealthSettings,
    PendingActivation, DNS_PORT,
};
use bez_platform::adapters::macos_xray::{DNS_SERVICE as LABEL, DNS_WATCH_SERVICE as WATCH};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::ffi::{CStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicI32, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const SUPPORT: &str = "/Library/Application Support/BezVPN";
const BINARY: &str = "/Library/Application Support/BezVPN/runtime/bezvpn-dns";
const HOSTS: &str = "/private/etc/hosts";
const PROBE: &str = "bez-smart-dns.invalid";
const MAX_BYTES: usize = 1024 * 1024;
static SIGNAL: AtomicI32 = AtomicI32::new(0);
static TEMP_ID: AtomicU64 = AtomicU64::new(0);
type Result<T> = std::result::Result<T, String>;

fn support(name: &str) -> PathBuf {
    Path::new(SUPPORT).join(name)
}
fn daemon(label: &str) -> PathBuf {
    Path::new("/Library/LaunchDaemons").join(format!("{label}.plist"))
}
fn service(label: &str) -> String {
    format!("system/{label}")
}
fn exists(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

extern "C" fn signal_handler(signal: i32) {
    SIGNAL.store(signal, Ordering::Relaxed);
}

/// STOP cleanup is independent of recovery success and of each component's
/// restore result. A broken DNS snapshot must never keep the fallback VPN alive.
fn finish_recovery<D, V>(recovery: Result<()>, stopped: bool, dns: D, vpn: V) -> Result<()>
where
    D: FnOnce() -> Result<()>,
    V: FnOnce() -> Result<()>,
{
    if !stopped {
        return recovery;
    }
    let dns_result = dns();
    let vpn_result = vpn();
    let mut failures = Vec::new();
    if let Err(error) = recovery {
        failures.push(format!("recovery: {error}"));
    }
    if let Err(error) = dns_result {
        failures.push(format!("DNS cleanup: {error}"));
    }
    if let Err(error) = vpn_result {
        failures.push(format!("fallback cleanup: {error}"));
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures.join("; "))
    }
}

/// An empty saved preference map has no owned DNS services. It is an
/// interrupted deactivation, and must finish even when remote health is off.
fn complete_empty_dns_snapshot<F>(owned: &[String], complete_off: F) -> Result<bool>
where
    F: FnOnce() -> Result<()>,
{
    if !owned.is_empty() {
        return Ok(false);
    }
    complete_off()?;
    Ok(true)
}

pub fn execute(arguments: &[String]) -> Result<i32> {
    #[cfg(target_os = "macos")]
    if arguments == ["smart"] {
        return smart::launch();
    }
    if arguments == ["serve"] {
        return server::serve(std::io::stdin().lock());
    }
    #[cfg(target_os = "macos")]
    if let Some(done) = settings::execute(arguments) {
        return done;
    }
    let [action, flag, uid] = arguments else {
        return Err("Invalid native DNS arguments".into());
    };
    if flag != "--owner-uid"
        || !matches!(
            action.as_str(),
            "check"
                | "on"
                | "off"
                | "service-on"
                | "service-off"
                | "sync-hosts"
                | "health"
                | "health-config"
                | "voice"
                | "hosts-vpn2"
                | "hosts-vusa"
                | "hosts-fin"
                | "hosts-off"
                | "hosts-confirm-vpn2"
                | "hosts-confirm-vusa"
                | "hosts-confirm-fin"
                | "vpn-pause"
                | "vpn-on"
                | "vpn-off"
                | "tailscale-smart-status"
                | "tailscale-smart-plan"
                | "tailscale-smart-apply"
                | "tailscale-smart-restore"
        )
    {
        return Err("Unsupported native DNS action".into());
    }
    let uid = uid
        .parse::<u32>()
        .ok()
        .filter(|uid| *uid > 0)
        .ok_or("Invalid installing user")?;
    if unsafe { libc::getuid() } != 0 || unsafe { libc::geteuid() } != 0 {
        return Err("Native DNS lifecycle requires the installed privileged helper".into());
    }
    let sudo_uid = std::env::var("SUDO_UID").ok();
    if sudo_uid
        .as_deref()
        .and_then(|value| value.parse::<u32>().ok())
        != Some(uid)
        && !(sudo_uid.is_none() && matches!(action.as_str(), "health" | "check"))
    {
        return Err("Unexpected native DNS helper caller".into());
    }
    unsafe {
        libc::umask(0o077);
    }
    for signal in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
        unsafe {
            libc::signal(signal, signal_handler as *const () as libc::sighandler_t);
        }
    }
    let context = Context {
        uid,
        stop: user_home(uid)?.join("Library/Application Support/BezCanary/STOP.json"),
    };
    context.verify_components(action)?;
    if action == "check" {
        return Ok(0);
    }
    if action.starts_with("tailscale-smart-") {
        return tailscale::execute(&context, action);
    }
    let input = if matches!(
        action.as_str(),
        "on" | "service-on" | "service-off" | "health-config" | "voice"
    ) {
        let mut bytes = Vec::new();
        std::io::stdin()
            .take(MAX_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| e.to_string())?;
        if bytes.len() > MAX_BYTES {
            return Err("Smart DNS input exceeds size limit".into());
        }
        serde_json::from_slice::<Value>(&bytes).map_err(|_| "Invalid Smart DNS JSON")?
    } else {
        Value::Null
    };
    let selected = if action.starts_with("service-") {
        Some(
            input
                .get("service")
                .and_then(Value::as_str)
                .filter(|id| valid_service(id))
                .ok_or("Некорректная сетевая служба")?
                .to_owned(),
        )
    } else {
        None
    };
    let Some(mut lock) = acquire_lock(matches!(action.as_str(), "health" | "voice"))? else {
        if action == "voice" {
            println!("busy");
        }
        return Ok(0);
    };
    if action == "voice" {
        context.cancellation()?;
        voice::apply(&input)?;
        println!(
            "{}",
            json!({"version":1,"ips":input["ips"],"port":input["port"]})
        );
        return Ok(0);
    }
    let recovery = context
        .recover_fallback()
        .and_then(|_| context.recover_hosts())
        .and_then(|_| context.recover_pending());
    let stopped = context.stop_requested();
    finish_recovery(
        recovery,
        stopped,
        || context.disable(None),
        || context.fallback_off(),
    )?;
    if stopped {
        context.stop_idle_watch()?;
        if matches!(
            action.as_str(),
            "on" | "service-on" | "vpn-on" | "vpn-pause"
        ) || (action.starts_with("hosts-") && action != "hosts-off")
        {
            return Err("Manual STOP latch blocks Smart DNS activation".into());
        }
        if !matches!(action.as_str(), "health-config" | "hosts-off") {
            return Ok(0);
        }
    }
    let result = match action.as_str() {
        "on" | "service-on" => context.enable(&input, selected.as_deref()),
        "off" | "service-off" => context
            .disable(selected.as_deref())
            .and_then(|_| context.stop_idle_watch()),
        "sync-hosts" => context.sync_hosts(None),
        "health" => match context.begin_health() {
            Ok(Some(round)) => {
                let measured = health::without_lock(
                    lock,
                    || context.measure(&round),
                    || acquire_lock(false).ok().flatten(),
                );
                let Some((again, verdicts)) = measured else {
                    // The action that has the lock also looks at STOP.
                    return Ok(0);
                };
                lock = again;
                verdicts.and_then(|verdicts| context.settle(&round, verdicts))
            }
            other => other.map(|_| ()),
        },
        "health-config" => context.set_health_settings(input),
        // Keep the command names for a client running across a system update.
        "vpn-pause" | "vpn-off" => context.fallback_off(),
        "vpn-on" => Err("macOS VPN requires Xray; the legacy service cannot be started".into()),

        "hosts-vpn2" | "hosts-vusa" | "hosts-fin" | "hosts-off" | "hosts-confirm-vpn2"
        | "hosts-confirm-vusa" | "hosts-confirm-fin" => context.apply_hosts(action),
        _ => unreachable!(),
    };
    if context.stop_requested() {
        let cleanup = finish_recovery(
            Ok(()),
            true,
            || context.disable(None),
            || context.fallback_off(),
        )
        .and_then(|_| context.stop_idle_watch());
        if let Err(error) = cleanup {
            return Err(format!("STOP cleanup failed: {error}"));
        }
        if matches!(
            action.as_str(),
            "on" | "service-on" | "vpn-on" | "vpn-pause"
        ) || (action.starts_with("hosts-") && action != "hosts-off")
        {
            return Err("Smart DNS activation cancelled by STOP".into());
        }
    }
    drop(lock);
    result.map(|_| 0)
}

struct Context {
    uid: u32,
    stop: PathBuf,
}
impl Context {
    fn verify_components(&self, action: &str) -> Result<()> {
        if action == "check" {
            self.hosts_policy()?;
        }
        for directory in [
            "/Library",
            "/Library/Application Support",
            SUPPORT,
            "/Library/Application Support/BezVPN/runtime",
            "/Library/LaunchDaemons",
            "/private",
            "/private/etc",
        ] {
            trusted(Path::new(directory), true)?;
        }
        let mut components = vec![BINARY];
        if matches!(action, "check" | "on" | "service-on") {
            components.push("/Library/Application Support/BezVPN/runtime/xray");
        }
        for component in components {
            trusted(Path::new(component), false)?;
            if fs::metadata(component).map_err(|e| e.to_string())?.mode() & 0o111 == 0 {
                return Err(format!(
                    "Privileged DNS component is not executable: {component}"
                ));
            }
        }
        Ok(())
    }
    fn stop_requested(&self) -> bool {
        match fs::symlink_metadata(&self.stop) {
            Ok(_) => true,
            Err(error) => error.kind() != std::io::ErrorKind::NotFound,
        }
    }
    fn cancellation(&self) -> Result<()> {
        if self.stop_requested() {
            Err("Manual STOP latch blocks Smart DNS activation".into())
        } else if SIGNAL.load(Ordering::Relaxed) != 0 {
            Err("Native DNS action interrupted".into())
        } else {
            Ok(())
        }
    }
    fn pause(&self, duration: Duration) -> Result<()> {
        let until = Instant::now() + duration;
        while Instant::now() < until {
            self.cancellation()?;
            thread::sleep(
                until
                    .saturating_duration_since(Instant::now())
                    .min(Duration::from_millis(100)),
            );
        }
        self.cancellation()
    }
    fn settings(&self) -> Result<HealthSettings> {
        let path = support("smart-dns-health.json");
        if !exists(&path) {
            return Ok(HealthSettings::default());
        }
        HealthSettings::parse(read_json(&path)?)
    }
    fn set_health_settings(&self, input: Value) -> Result<()> {
        let settings = HealthSettings::parse(input)?;
        let path = support("smart-dns-health.json");
        let previous = if exists(&path) {
            Some(read_bounded(&path, MAX_BYTES)?)
        } else {
            None
        };
        save(
            &path,
            &serde_json::to_vec(&settings).map_err(|e| e.to_string())?,
            0o644,
        )?;
        if exists(&support("smart-dns-network.plist")) {
            if let Err(error) = self.install_watch(false, &settings) {
                if let Some(previous) = previous {
                    save(&path, &previous, 0o644)?;
                } else {
                    remove(&path)?;
                }
                let _ = self.install_watch(false, &self.settings()?);
                return Err(error);
            }
        }
        remove(&support("smart-dns-health-next"))?;
        if settings.mode == "off" {
            remove(&support("smart-dns-last-error"))?;
        }
        println!(
            "{}",
            serde_json::to_string(&settings).map_err(|e| e.to_string())?
        );
        Ok(())
    }
    fn snapshot(&self) -> Result<Vec<String>> {
        let path = support("smart-dns-network.plist");
        if !exists(&path) {
            return Ok(Vec::new());
        }
        let value = read_plist(&path)?;
        let map = value.as_object().ok_or("Invalid saved DNS preferences")?;
        if map.len() > 256
            || map
                .iter()
                .any(|(id, settings)| !valid_service(id) || !settings.is_object())
        {
            return Err("Invalid saved DNS service preferences".into());
        }
        Ok(map.keys().cloned().collect())
    }
    fn preferences(&self, action: &str, selected: Option<&str>) -> Result<()> {
        let snapshot = support("smart-dns-network.plist");
        if exists(&snapshot) {
            trusted(&snapshot, false)?;
        }
        #[cfg(target_os = "macos")]
        let args = settings::dns_words(action, selected);
        #[cfg(not(target_os = "macos"))]
        let args = [Some(action), selected]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>();
        run(BINARY, &args, None, Duration::from_secs(8))?;
        trusted(&snapshot, false)?;
        Ok(())
    }
    fn system_dns(&self) -> Result<bool> {
        let result = run("/usr/sbin/scutil", &["--dns"], None, Duration::from_secs(3))?;
        Ok(primary_dns_applied(&String::from_utf8_lossy(&result)))
    }
    fn primary_services(&self) -> Result<BTreeSet<String>> {
        let output = run(
            "/usr/sbin/scutil",
            &[],
            Some(b"show State:/Network/Global/IPv4\nshow State:/Network/Global/IPv6\n"),
            Duration::from_secs(3),
        )?;
        let text = String::from_utf8_lossy(&output);
        Ok(text
            .lines()
            .filter_map(|line| line.trim().split_once(':'))
            .filter(|(key, value)| key.trim() == "PrimaryService" && valid_service(value.trim()))
            .map(|(_, value)| value.trim().to_owned())
            .collect())
    }
    fn sync_hosts(&self, selected: Option<&str>) -> Result<()> {
        if !exists(&support("smart-dns-network.plist")) || !exists(&daemon(LABEL)) {
            return Ok(());
        }
        let mut applied = self.system_dns()?;
        if let Some(selected) = selected {
            if !applied && self.primary_services()?.contains(selected) {
                for _ in 0..20 {
                    self.pause(Duration::from_millis(250))?;
                    applied = self.system_dns()?;
                    if applied {
                        break;
                    }
                }
                if !applied && self.primary_services()?.contains(selected) {
                    return Err("macOS не выбрала локальный DNS-сервер BezVPN; проверьте другой подключённый VPN".into());
                }
            }
        }
        if applied {
            self.suspend_hosts()
        } else {
            self.resume_hosts()
        }
    }
    fn suspend_hosts(&self) -> Result<()> {
        let host_path = Path::new(HOSTS);
        let original = read_text(host_path)?;
        let (remaining, managed) = split_managed_hosts(&original)?;
        let saved = support("smart-dns-hosts");
        if exists(&saved) {
            let previous = read_text(&saved)?;
            if !managed.is_empty() && previous != managed {
                return Err("Managed hosts changed while Smart DNS was active".into());
            }
        } else {
            save(&saved, managed.as_bytes(), 0o600)?;
        }
        if !super::model::has_localhost_mapping(&remaining) {
            return Err("DNS suspension would remove localhost".into());
        }
        if remaining != original {
            if read_text(host_path)? != original {
                return Err("Hosts changed during DNS activation; retry".into());
            }
            save(host_path, remaining.as_bytes(), 0o644)?;
        }
        Ok(())
    }
    fn resume_hosts(&self) -> Result<()> {
        let saved = support("smart-dns-hosts");
        if !exists(&saved) {
            return Ok(());
        }
        let original = read_text(Path::new(HOSTS))?;
        let result = restore_managed_hosts(&original, &read_text(&saved)?)?;
        if !super::model::has_localhost_mapping(&result) {
            return Err("DNS hosts restore would remove localhost".into());
        }
        if result != original {
            if read_text(Path::new(HOSTS))? != original {
                return Err("Hosts changed during DNS restore; retry".into());
            }
            save(Path::new(HOSTS), result.as_bytes(), 0o644)?;
        }
        remove(&saved)
    }

    fn install_watch(&self, guardian: bool, settings: &HealthSettings) -> Result<()> {
        let path = daemon(WATCH);
        // Keep a cheap local guardian even with remote health probes disabled:
        // STOP, interrupted transactions and primary-service hosts changes still matter.
        let desired = json!({
            "Label": WATCH, "RunAtLoad": guardian || settings.mode == "warn", "StartInterval": 15,
            "ProgramArguments": [BINARY, "health", "--owner-uid", self.uid.to_string()],
            "ProcessType": "Background",
            "StandardOutPath": "/Library/Logs/BezVPN-smart-dns-health.log",
            "StandardErrorPath": "/Library/Logs/BezVPN-smart-dns-health.log"
        });
        let was_loaded = loaded(WATCH)?;
        let previous = if exists(&path) {
            if was_loaded && read_plist(&path)? == desired {
                return Ok(());
            }
            Some(read_bounded(&path, MAX_BYTES)?)
        } else {
            None
        };
        if was_loaded {
            run(
                "/bin/launchctl",
                &["bootout", &service(WATCH)],
                None,
                Duration::from_secs(8),
            )?;
        }
        let change = (|| {
            save_plist(&path, &desired)?;
            run(
                "/bin/launchctl",
                &["enable", &service(WATCH)],
                None,
                Duration::from_secs(5),
            )?;
            run(
                "/bin/launchctl",
                &[
                    "bootstrap",
                    "system",
                    path.to_str().ok_or("Invalid health daemon path")?,
                ],
                None,
                Duration::from_secs(8),
            )?;
            Ok(())
        })();
        if let Err(error) = change {
            if let Some(previous) = previous {
                save(&path, &previous, 0o644)?;
                if was_loaded {
                    let _ = run(
                        "/bin/launchctl",
                        &[
                            "bootstrap",
                            "system",
                            path.to_str().ok_or("Invalid health daemon path")?,
                        ],
                        None,
                        Duration::from_secs(8),
                    );
                }
            } else {
                remove(&path)?;
            }
            return Err(error);
        }
        Ok(())
    }
    fn stop_watch(&self) -> Result<()> {
        remove(&daemon(WATCH))?;
        // This may unload the current health job. All persisted cleanup precedes it.
        if loaded(WATCH)? {
            run(
                "/bin/launchctl",
                &["bootout", &service(WATCH)],
                None,
                Duration::from_secs(8),
            )?;
        }
        Ok(())
    }
    fn stop_idle_watch(&self) -> Result<()> {
        if !exists(&support("smart-dns-network.plist"))
            && !exists(&support("smart-dns-pending.json"))
            && !exists(&support("native-hosts-pending.json"))
            && !exists(&support("native-fallback-pending.json"))
            && !exists(&support("native-fallback-owner.json"))
        {
            self.stop_watch()?;
        }
        Ok(())
    }
}

#[path = "files.rs"]
mod files;
use files::*;
#[path = "commands.rs"]
mod commands;
use commands::*;
#[cfg(test)]
#[path = "macos_tests.rs"]
mod tests;

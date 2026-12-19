#[cfg(test)]
#[path = "desktop_dns_plan.rs"]
mod desktop_dns_plan;
#[path = "fallback.rs"]
mod fallback;
#[path = "hosts.rs"]
mod hosts;
#[path = "tailscale.rs"]
mod tailscale;
use super::model::{
    primary_dns_applied, restore_managed_hosts, split_managed_hosts, valid_service, HealthSettings,
    PendingActivation, DNS_PORT,
};
use bez_platform::policy::smart_dns::compile_smart_dns_config;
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
const LABEL: &str = "com.bezrabotnyi.bez-smart-dns";
const WATCH: &str = "com.bezrabotnyi.bez-smart-dns.health";
const ENGINE: &str = "/Library/Application Support/BezVPN/sing-box";
const PREFERENCES: &str = "/Library/Application Support/BezVPN/smart-dns-preferences";
const BINARY: &str = "/Library/Application Support/BezVPN/runtime/bez-native-dns";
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
    let [action, flag, uid] = arguments else {
        return Err("Invalid native DNS arguments".into());
    };
    if flag != "--owner-uid"
        || !matches!(
            action.as_str(),
            "check"
                | "on"
                | "guarded-on"
                | "off"
                | "service-on"
                | "service-off"
                | "sync-hosts"
                | "health"
                | "health-config"
                | "hosts-vpn2"
                | "hosts-vusa"
                | "hosts-fin"
                | "hosts-off"
                | "hosts-confirm-vpn2"
                | "hosts-confirm-vusa"
                | "hosts-confirm-fin"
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
        "on" | "guarded-on" | "service-on" | "service-off" | "health-config" | "vpn-on"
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
    let Some(_lock) = acquire_lock(action == "health")? else {
        return Ok(0);
    };
    let guarded = if action == "guarded-on" {
        let map = input
            .as_object()
            .filter(|map| map.len() == 2)
            .ok_or("invalid guarded DNS envelope")?;
        let binding = map
            .get("binding")
            .and_then(Value::as_str)
            .ok_or("missing guarded DNS binding")?;
        let config = map
            .get("config")
            .ok_or("missing guarded DNS configuration")?;
        // Never recover stale foreign state as part of admitting this generation.
        for name in [
            "smart-dns-network.plist",
            "smart-dns-pending.json",
            "smart-dns-global",
            "native-fallback-owner.json",
            "native-fallback-pending.json",
            "native-hosts-pending.json",
        ] {
            if exists(&support(name)) {
                return Err("guarded DNS requires a clean ownership preimage".into());
            }
        }
        context.authorize_guarded_dns(binding)?;
        Some((binding, config))
    } else {
        None
    };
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
            "on" | "guarded-on" | "service-on" | "vpn-on"
        ) || (action.starts_with("hosts-") && action != "hosts-off")
        {
            return Err("Manual STOP latch blocks Smart DNS activation".into());
        }
        if !matches!(action.as_str(), "health-config" | "hosts-off") {
            return Ok(0);
        }
    }
    let result = match action.as_str() {
        "on" | "service-on" => context.enable(&input, selected.as_deref(), None),
        "guarded-on" => {
            let (binding, config) = guarded.ok_or("missing exact guarded DNS admission")?;
            context.enable(config, None, Some(binding))
        }
        "off" | "service-off" => context
            .disable(selected.as_deref())
            .and_then(|_| context.stop_idle_watch()),
        "sync-hosts" => context.sync_hosts(None),
        "health" => context.periodic_health(),
        "health-config" => context.set_health_settings(input),
        "vpn-on" => context.fallback_on(
            input
                .as_u64()
                .and_then(|port| u16::try_from(port).ok())
                .ok_or("Invalid fallback SOCKS port")?,
        ),
        "vpn-off" => context.fallback_off(),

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
            "on" | "guarded-on" | "service-on" | "vpn-on"
        ) || (action.starts_with("hosts-") && action != "hosts-off")
        {
            return Err("Smart DNS activation cancelled by STOP".into());
        }
    }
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
            super::model::fallback_config(&read_text(&support("tun-template.json"))?, 28108)?;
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
        if matches!(action, "check" | "on" | "guarded-on" | "service-on") {
            components.extend([ENGINE, PREFERENCES]);
        } else if exists(&support("smart-dns-network.plist")) {
            components.push(PREFERENCES);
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
        let mut args = vec![action, snapshot.to_str().ok_or("Invalid snapshot path")?];
        if let Some(selected) = selected {
            args.push(selected);
        }
        run(PREFERENCES, &args, None, Duration::from_secs(8))?;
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
                    return Err("macOS не выбрала локальный DNS-сервер Bez; проверьте другой подключённый VPN".into());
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

    fn authorize_guarded_dns(&self, binding: &str) -> Result<String> {
        self.cancellation()?;
        if binding.len() != 64
            || !binding
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err("invalid guarded DNS binding".into());
        }
        let broker = "/Library/Application Support/BezVPN/runtime/bez-native-xray";
        trusted(Path::new(broker), false)?;
        let frame = format!("{binding}\n");
        let uid = self.uid.to_string();
        let reply = try_run_guarded_with_owner(
            broker,
            &["authorize-guarded-dns", "--owner-uid", &uid],
            Some(frame.as_bytes()),
            Duration::from_secs(9),
            Some(&self.stop),
            Some(self.uid),
        )?;
        if !reply.success {
            return Err("native guarded DNS receipt is unverified".into());
        }
        let generation = std::str::from_utf8(&reply.stdout)
            .map_err(|_| "invalid guarded DNS receipt encoding")?
            .strip_prefix("guarded-dns-preimage-bound:")
            .and_then(|value| value.strip_suffix('\n'))
            .ok_or("native guarded DNS receipt is unverified")?;
        if generation.len() != 64
            || !generation
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err("native guarded DNS generation is unverified".into());
        }
        self.cancellation()?;
        Ok(generation.into())
    }
    fn record_guarded_dns_checkpoint(&self, generation: &str) -> Result<()> {
        self.cancellation()?;
        let path = support("native-watchdog-dns-generation");
        let record = format!(
            "bez.native-watchdog-dns-generation.v1\n{}\n{generation}\n",
            self.uid
        );
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path)
            .map_err(|error| error.to_string())?;
        file.write_all(record.as_bytes())
            .map_err(|error| error.to_string())?;
        file.sync_all().map_err(|error| error.to_string())?;
        fs::File::open(SUPPORT)
            .and_then(|dir| dir.sync_all())
            .map_err(|error| error.to_string())?;
        self.cancellation()
    }
    fn enable(
        &self,
        input: &Value,
        selected: Option<&str>,
        guarded_binding: Option<&str>,
    ) -> Result<()> {
        self.cancellation()?;
        if tailscale::configured(self.uid)? {
            return Err(
                "Tailscale Smart still owns scoped DNS; restore it before local Smart DNS".into(),
            );
        }
        let socks = match input.get("socksPort") {
            Some(value) => value
                .as_u64()
                .and_then(|v| u16::try_from(v).ok())
                .filter(|v| *v >= 1024)
                .ok_or("Некорректный порт SOCKS")?,
            None => 28108,
        };
        let payload = if input.is_array() {
            json!({"rules":input})
        } else {
            input.clone()
        };
        let config =
            compile_smart_dns_config(&payload, "macos", &support("smart-dns-cache.db"), socks)
                .map_err(|error| error.to_string())?;
        let settings = self.settings()?;
        let snapshot = support("smart-dns-network.plist");
        let plist = daemon(LABEL);
        if exists(&snapshot) && exists(&plist) {
            let existing = read_json(&support("smart-dns.json"))?;
            let native_sites = existing
                .get("inbounds")
                .and_then(Value::as_array)
                .is_some_and(|items| {
                    items.iter().any(|value| {
                        value.get("tag").and_then(Value::as_str) == Some("sites")
                            && value.get("type").and_then(Value::as_str) == Some("tun")
                    })
                });
            if !native_sites {
                self.disable(None)?;
            }
        }
        let was_active = exists(&snapshot) && exists(&plist);
        if exists(&snapshot) != exists(&plist) {
            return Err(
                "Незавершённая настройка Smart DNS. Выключите Smart DNS и повторите.".into(),
            );
        }
        let pending = PendingActivation::new(
            was_active,
            self.snapshot()?,
            exists(&support("smart-dns-global")),
        );
        save(
            &support("smart-dns-pending.json"),
            &serde_json::to_vec(&pending).map_err(|e| e.to_string())?,
            0o600,
        )?;
        // A crash cannot leave DNS pointing to a dead resolver: the guardian is
        // installed before the first engine/preferences mutation and shares this flock.
        if let Err(error) = self.install_watch(true, &settings) {
            remove(&support("smart-dns-pending.json"))?;
            return Err(error);
        }
        let result = (|| {
            if !was_active {
                self.start_engine(&config)?;
            }
            self.cancellation()?;
            if !self
                .dig(PROBE, false, None)?
                .iter()
                .any(|answer| answer == "127.0.0.1")
            {
                return Err("Локальный Smart DNS не отвечает".into());
            }
            if let Some(binding) = guarded_binding {
                let generation = self.authorize_guarded_dns(binding)?;
                self.record_guarded_dns_checkpoint(&generation)?;
            }
            self.preferences("apply", selected)?;
            if self.snapshot()?.is_empty() {
                return Err(
                    "Smart DNS activation did not record ownership of any network service".into(),
                );
            }
            self.cancellation()?;
            flush_dns();
            self.sync_hosts(selected)?;
            if selected.is_none() {
                let mut applied = false;
                for _ in 0..20 {
                    self.cancellation()?;
                    if self.system_dns()? {
                        applied = true;
                        break;
                    }
                    self.pause(Duration::from_millis(250))?;
                }
                if !applied {
                    return Err("macOS не выбрала локальный DNS-сервер Bez; проверьте другой подключённый VPN".into());
                }
                self.suspend_hosts()?;
                save(&support("smart-dns-global"), b"", 0o600)?;
            }
            remove(&support("smart-dns-last-error"))?;
            remove(&support("smart-dns-health-next"))?;
            if settings.mode == "warn" {
                save(&support("smart-dns-health-start"), b"", 0o600)?;
            }
            if settings.mode == "strict" {
                let deadline =
                    Instant::now() + Duration::from_secs(settings.budget_seconds().min(85));
                self.pause(Duration::from_secs(settings.grace))?;
                if !self.check_connection(selected, &settings, deadline)? {
                    return Err("Smart DNS отключён: проверка не пройдена. Прежние настройки DNS восстановлены.".into());
                }
                save(
                    &support("smart-dns-health-next"),
                    (now() + settings.interval).to_string().as_bytes(),
                    0o600,
                )?;
            }
            self.cancellation()?;
            self.install_watch(false, &settings)?;
            remove(&support("smart-dns-pending.json"))?;
            Ok(())
        })();
        if let Err(error) = result {
            if let Err(rollback) = self.recover_pending() {
                let _ = self.record_failure(&format!("{error}. DNS rollback pending: {rollback}"));
                return Err(format!("{error}; DNS rollback pending: {rollback}"));
            }
            return Err(error);
        }
        Ok(())
    }
    fn start_engine(&self, config: &Value) -> Result<()> {
        let config_path = support("smart-dns.json");
        save(
            &config_path,
            &serde_json::to_vec(config).map_err(|e| e.to_string())?,
            0o600,
        )?;
        run(
            ENGINE,
            &[
                "check",
                "-c",
                config_path.to_str().ok_or("Invalid DNS config path")?,
            ],
            None,
            Duration::from_secs(8),
        )?;
        self.cancellation()?;
        let plist = daemon(LABEL);
        save_plist(
            &plist,
            &json!({
                "Label": LABEL, "ProgramArguments": [ENGINE, "run", "-c", config_path],
                "RunAtLoad": true, "KeepAlive": true,
                "StandardOutPath": "/Library/Logs/BezVPN-smart-dns.log",
                "StandardErrorPath": "/Library/Logs/BezVPN-smart-dns.log"
            }),
        )?;
        run(
            "/bin/launchctl",
            &["enable", &service(LABEL)],
            None,
            Duration::from_secs(5),
        )?;
        run(
            "/bin/launchctl",
            &[
                "bootstrap",
                "system",
                plist.to_str().ok_or("Invalid DNS daemon path")?,
            ],
            None,
            Duration::from_secs(8),
        )?;
        for _ in 0..6 {
            self.cancellation()?;
            if self
                .dig(PROBE, false, None)?
                .iter()
                .any(|answer| answer == "127.0.0.1")
                && self
                    .dig(PROBE, true, None)?
                    .iter()
                    .any(|answer| answer == "127.0.0.1")
            {
                return Ok(());
            }
            self.pause(Duration::from_millis(250))?;
        }
        Err(format!(
            "Local Smart DNS did not open TCP and UDP port {DNS_PORT}"
        ))
    }
    fn disable(&self, selected: Option<&str>) -> Result<()> {
        let snapshot = support("smart-dns-network.plist");
        if exists(&snapshot) {
            if let Some(selected) = selected {
                let before = self.snapshot()?;
                if before.iter().any(|id| id == selected) {
                    self.preferences("restore", Some(selected))?;
                }
                flush_dns();
                let remaining = self.snapshot()?;
                if remaining.iter().any(|id| id == selected) {
                    return Err(
                        "Selected DNS service was not restored; saved preferences retained".into(),
                    );
                }
                if !remaining.is_empty() {
                    self.sync_hosts(None)?;
                    return Ok(());
                }
            }
            self.preferences("restore", None)?;
            flush_dns();
            if !self.snapshot()?.is_empty() {
                return Err("Some DNS services are unavailable; saved preferences and resolver retained for retry".into());
            }
            self.resume_hosts()?;
            remove(&snapshot)?;
        } else {
            // Recover an interrupted hosts suspension even when no DNS apply completed.
            self.resume_hosts()?;
        }
        if loaded(LABEL)? {
            run(
                "/bin/launchctl",
                &["bootout", &service(LABEL)],
                None,
                Duration::from_secs(8),
            )?;
        }
        remove(&daemon(LABEL))?;
        for name in [
            "smart-dns.json",
            "smart-dns-global",
            "smart-dns-health-start",
            "smart-dns-health-next",
        ] {
            remove(&support(name))?;
        }
        Ok(())
    }
    fn recover_pending(&self) -> Result<()> {
        let path = support("smart-dns-pending.json");
        if !exists(&path) {
            return Ok(());
        }
        let pending: PendingActivation = serde_json::from_value(read_json(&path)?)
            .map_err(|_| "Invalid pending DNS activation journal")?;
        pending.validate()?;
        if !pending.before_active {
            self.disable(None)?;
        } else {
            let current = self.snapshot()?;
            for selected in pending.newly_selected(&current) {
                self.disable(Some(selected))?;
            }
            if self.snapshot()?.is_empty() {
                self.disable(None)?;
            } else {
                self.sync_hosts(None)?;
            }
            if pending.global_before && !self.snapshot()?.is_empty() {
                save(&support("smart-dns-global"), b"", 0o600)?;
            } else {
                remove(&support("smart-dns-global"))?;
            }
        }
        remove(&path)?;
        self.record_failure("Восстановлены настройки после прерванного включения Smart DNS.")?;
        self.stop_idle_watch()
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
    fn record_failure(&self, reason: &str) -> Result<()> {
        save(
            &support("smart-dns-last-error"),
            format!("{} · {reason}", now()).as_bytes(),
            0o644,
        )
    }

    fn periodic_health(&self) -> Result<()> {
        self.fallback_health()?;
        if !exists(&support("smart-dns-network.plist")) {
            return self.stop_idle_watch();
        }
        if complete_empty_dns_snapshot(&self.snapshot()?, || {
            self.disable(None)?;
            self.stop_idle_watch()
        })? {
            return Ok(());
        }
        self.sync_hosts(None)?;
        let settings = self.settings()?;
        if settings.mode == "off" {
            return Ok(());
        }
        let next_path = support("smart-dns-health-next");
        if exists(&next_path) {
            let next = read_text(&next_path)?
                .trim()
                .parse::<u64>()
                .map_err(|_| "Invalid DNS health schedule")?;
            if next > now() && next <= now() + 600 {
                return Ok(());
            }
        }
        save(
            &next_path,
            (now() + settings.interval).to_string().as_bytes(),
            0o600,
        )?;
        let deadline = Instant::now() + Duration::from_secs(settings.budget_seconds().min(85));
        let startup = support("smart-dns-health-start");
        if exists(&startup) {
            remove(&startup)?;
            self.pause(Duration::from_secs(settings.grace))?;
        }
        if exists(&support("smart-dns-global")) {
            self.check_connection(None, &settings, deadline)?;
        } else {
            let saved = self.snapshot()?;
            for selected in self.primary_services()? {
                if saved.contains(&selected)
                    && !self.check_connection(Some(&selected), &settings, deadline)?
                {
                    break;
                }
            }
        }
        self.stop_idle_watch()
    }
    fn check_connection(
        &self,
        selected: Option<&str>,
        settings: &HealthSettings,
        deadline: Instant,
    ) -> Result<bool> {
        if settings.mode == "off" {
            return Ok(true);
        }
        if let Some(selected) = selected {
            if !self.primary_services()?.contains(selected) {
                return Ok(true);
            }
        }
        let mut reason = "macOS не выбрала локальный DNS".to_owned();
        for attempt in 0..settings.attempts {
            self.cancellation()?;
            let result = (|| {
                let output = run(
                    "/usr/sbin/scutil",
                    &["--dns"],
                    None,
                    remaining(deadline, Duration::from_secs(3))?,
                )?;
                if !primary_dns_applied(&String::from_utf8_lossy(&output)) {
                    return Err("macOS не выбрала локальный DNS".into());
                }
                self.verify_site_route(settings, deadline)?;
                if self.https_status(
                    "https://www.google.com/generate_204",
                    None,
                    settings,
                    deadline,
                )? != "204"
                {
                    return Err("Google не вернул HTTP 204".into());
                }
                Ok(())
            })();
            match result {
                Ok(()) => {
                    remove(&support("smart-dns-last-error"))?;
                    return Ok(true);
                }
                Err(error) => reason = error,
            }
            if attempt + 1 < settings.attempts && Instant::now() < deadline {
                self.pause(
                    Duration::from_secs(settings.retry_delay)
                        .min(deadline.saturating_duration_since(Instant::now())),
                )?;
            }
            if Instant::now() >= deadline {
                break;
            }
        }
        self.cancellation()?;
        if let Some(selected) = selected {
            if !self.primary_services()?.contains(selected) {
                return Ok(true);
            }
        }
        if settings.mode == "warn" {
            self.record_failure(&format!("{reason}. Smart DNS оставлен включённым."))?;
            return Ok(true);
        }
        self.disable(selected)?;
        self.record_failure(&format!("{reason}. Прежний DNS восстановлен."))?;
        Ok(false)
    }
    fn verify_site_route(&self, settings: &HealthSettings, deadline: Instant) -> Result<()> {
        let answers = self.dig("example.com", false, Some(deadline))?;
        if !answers
            .iter()
            .filter_map(|answer| answer.parse::<std::net::Ipv4Addr>().ok())
            .any(|ip| {
                !ip.is_loopback()
                    && !ip.is_unspecified()
                    && !ip.is_private()
                    && !ip.is_link_local()
                    && !ip.is_multicast()
            })
        {
            return Err("Smart DNS не разрешает публичные домены".into());
        }
        let answers = self.dig("chatgpt.com", false, Some(deadline))?;
        let alias = answers.iter().find(|answer| {
            answer.as_str() == "203.0.113.1"
                || answer.parse::<std::net::Ipv4Addr>().is_ok_and(|ip| {
                    let octets = ip.octets();
                    octets[0] == 198 && matches!(octets[1], 18 | 19)
                })
        });
        if let Some(alias) = alias {
            let resolve = format!("chatgpt.com:443:{alias}");
            let code = self.https_status(
                "https://chatgpt.com/cdn-cgi/trace",
                Some(&resolve),
                settings,
                deadline,
            )?;
            if !matches!(code.parse::<u16>(), Ok(100..=599)) {
                return Err("HTTPS через виртуальный адрес и Xray недоступен".into());
            }
        }
        if answers.is_empty() {
            let port = DNS_PORT.to_string();
            let output = try_run(
                "/usr/bin/dig",
                &[
                    "@127.0.0.1",
                    "-p",
                    &port,
                    "chatgpt.com",
                    "A",
                    "+time=1",
                    "+tries=1",
                ],
                None,
                remaining(deadline, Duration::from_secs(3))?,
            )?;
            if !String::from_utf8_lossy(&output.stdout).contains("status: NXDOMAIN") {
                return Err("Smart DNS не получил ответ для проверки маршрута".into());
            }
        }
        Ok(())
    }
    fn https_status(
        &self,
        url: &str,
        resolve: Option<&str>,
        settings: &HealthSettings,
        deadline: Instant,
    ) -> Result<String> {
        self.cancellation()?;
        let timeout = remaining(deadline, Duration::from_secs(settings.timeout))?;
        let max_time = format!("{:.3}", timeout.as_secs_f64());
        let connect_time = format!("{:.3}", timeout.as_secs_f64().min(5.0));
        let mut args = vec![
            "-q",
            "--silent",
            "--output",
            "/dev/null",
            "--write-out",
            "%{http_code}",
            "--noproxy",
            "*",
            "--connect-timeout",
            &connect_time,
            "--max-time",
            &max_time,
        ];
        if let Some(resolve) = resolve {
            args.extend(["--resolve", resolve]);
        }
        args.push(url);
        let output = try_run_guarded("/usr/bin/curl", &args, None, timeout, Some(&self.stop))?;
        if output.success {
            Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
        } else {
            Ok(String::new())
        }
    }
    fn dig(&self, name: &str, tcp: bool, deadline: Option<Instant>) -> Result<Vec<String>> {
        let port = DNS_PORT.to_string();
        let mut args = vec![
            "@127.0.0.1",
            "-p",
            &port,
            name,
            "A",
            "+short",
            "+time=1",
            "+tries=1",
        ];
        if tcp {
            args.push("+tcp");
        }
        let timeout = match deadline {
            Some(deadline) => remaining(deadline, Duration::from_secs(3))?,
            None => Duration::from_secs(3),
        };
        let result = try_run_guarded("/usr/bin/dig", &args, None, timeout, Some(&self.stop))?;
        if !result.success {
            return Ok(Vec::new());
        }
        Ok(String::from_utf8_lossy(&result.stdout)
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(str::to_owned)
            .collect())
    }
}

fn trusted(path: &Path, directory: bool) -> Result<()> {
    let metadata =
        fs::symlink_metadata(path).map_err(|error| format!("{}: {error}", path.display()))?;
    if metadata.uid() != 0
        || metadata.mode() & 0o022 != 0
        || metadata.file_type().is_symlink()
        || if directory {
            !metadata.is_dir()
        } else {
            !metadata.is_file()
        }
    {
        return Err(format!("Untrusted privileged DNS path: {}", path.display()));
    }
    Ok(())
}
fn user_home(uid: u32) -> Result<PathBuf> {
    let entry = unsafe { libc::getpwuid(uid) };
    if entry.is_null() {
        return Err("Installing account is unavailable".into());
    }
    let entry = unsafe { &*entry };
    if entry.pw_uid != uid || entry.pw_dir.is_null() {
        return Err("Installing account is invalid".into());
    }
    let home = PathBuf::from(OsString::from_vec(
        unsafe { CStr::from_ptr(entry.pw_dir) }.to_bytes().to_vec(),
    ));
    if !home.is_absolute() {
        return Err("Installing account home is invalid".into());
    }
    Ok(home)
}
fn acquire_lock(background: bool) -> Result<Option<File>> {
    let path = support("smart-dns.lock");
    if exists(&path) {
        trusted(&path, false)?;
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&path)
        .map_err(|e| e.to_string())?;
    if file.metadata().map_err(|e| e.to_string())?.uid() != 0 {
        return Err("Untrusted DNS lock".into());
    }
    let until = Instant::now() + Duration::from_secs(12);
    loop {
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Ok(Some(file));
        }
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::EWOULDBLOCK) {
            return Err(error.to_string());
        }
        if background {
            return Ok(None);
        }
        if Instant::now() >= until || SIGNAL.load(Ordering::Relaxed) != 0 {
            return Err("Another Smart DNS action is running; retry".into());
        }
        thread::sleep(Duration::from_millis(50));
    }
}
fn read_bounded(path: &Path, limit: usize) -> Result<Vec<u8>> {
    trusted(path, false)?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| e.to_string())?;
    let metadata = file.metadata().map_err(|e| e.to_string())?;
    if !metadata.is_file() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
        return Err("Untrusted privileged DNS file".into());
    }
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() > limit {
        return Err("Privileged DNS file exceeds size limit".into());
    }
    Ok(bytes)
}
fn read_text(path: &Path) -> Result<String> {
    String::from_utf8(read_bounded(path, MAX_BYTES)?)
        .map_err(|_| "Invalid UTF-8 in privileged DNS state".into())
}
fn read_json(path: &Path) -> Result<Value> {
    serde_json::from_slice(&read_bounded(path, MAX_BYTES)?)
        .map_err(|_| "Invalid privileged DNS JSON".into())
}
fn read_plist(path: &Path) -> Result<Value> {
    trusted(path, false)?;
    let output = run(
        "/usr/bin/plutil",
        &[
            "-convert",
            "json",
            "-o",
            "-",
            path.to_str().ok_or("Invalid plist path")?,
        ],
        None,
        Duration::from_secs(5),
    )?;
    serde_json::from_slice(&output).map_err(|_| "Invalid saved DNS property list".into())
}
fn save(path: &Path, data: &[u8], mode: u32) -> Result<()> {
    let parent = path.parent().ok_or("Invalid privileged DNS path")?;
    trusted(parent, true)?;
    if exists(path) {
        trusted(path, false)?;
    }
    let temporary = parent.join(format!(
        ".bez-native-dns-{}-{}",
        std::process::id(),
        TEMP_ID.fetch_add(1, Ordering::Relaxed)
    ));
    let result = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&temporary)
            .map_err(|e| e.to_string())?;
        file.set_permissions(fs::Permissions::from_mode(mode))
            .map_err(|e| e.to_string())?;
        file.write_all(data).map_err(|e| e.to_string())?;
        file.sync_all().map_err(|e| e.to_string())?;
        if exists(path) {
            trusted(path, false)?;
        }
        fs::rename(&temporary, path).map_err(|e| e.to_string())?;
        File::open(parent)
            .and_then(|directory| directory.sync_all())
            .map_err(|e| e.to_string())?;
        Ok(())
    })();
    let _ = fs::remove_file(&temporary);
    result
}
fn remove(path: &Path) -> Result<()> {
    if !exists(path) {
        return Ok(());
    }
    trusted(path, false)?;
    fs::remove_file(path).map_err(|e| e.to_string())
}
fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}
fn plist_xml(value: &Value) -> Result<String> {
    match value {
        Value::String(value) => Ok(format!("<string>{}</string>", xml_escape(value))),
        Value::Bool(value) => Ok(if *value { "<true/>" } else { "<false/>" }.into()),
        Value::Number(value) if value.as_u64().is_some() => {
            Ok(format!("<integer>{value}</integer>"))
        }
        Value::Array(values) => Ok(format!(
            "<array>{}</array>",
            values
                .iter()
                .map(plist_xml)
                .collect::<Result<Vec<_>>>()?
                .join("")
        )),
        Value::Object(values) => {
            let mut output = String::from("<dict>");
            for (key, value) in values {
                output.push_str(&format!(
                    "<key>{}</key>{}",
                    xml_escape(key),
                    plist_xml(value)?
                ));
            }
            output.push_str("</dict>");
            Ok(output)
        }
        _ => Err("Invalid launchd property list value".into()),
    }
}
fn save_plist(path: &Path, value: &Value) -> Result<()> {
    save(path, format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?><!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\"><plist version=\"1.0\">{}</plist>\n", plist_xml(value)?).as_bytes(), 0o644)
}
fn loaded(label: &str) -> Result<bool> {
    Ok(try_run(
        "/bin/launchctl",
        &["print", &service(label)],
        None,
        Duration::from_secs(3),
    )?
    .success)
}
fn flush_dns() {
    let _ = try_run(
        "/usr/bin/dscacheutil",
        &["-flushcache"],
        None,
        Duration::from_secs(3),
    );
    let _ = try_run(
        "/usr/bin/killall",
        &["-HUP", "mDNSResponder"],
        None,
        Duration::from_secs(3),
    );
}
fn remaining(deadline: Instant, cap: Duration) -> Result<Duration> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err("Smart DNS health deadline exceeded".into());
    }
    Ok(left.min(cap))
}
struct Output {
    code: i32,
    success: bool,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}
fn try_run(
    program: &str,
    args: &[&str],
    input: Option<&[u8]>,
    timeout: Duration,
) -> Result<Output> {
    try_run_guarded(program, args, input, timeout, None)
}
fn try_run_guarded(
    program: &str,
    args: &[&str],
    input: Option<&[u8]>,
    timeout: Duration,
    stop: Option<&Path>,
) -> Result<Output> {
    try_run_guarded_with_owner(program, args, input, timeout, stop, None)
}
fn try_run_guarded_with_owner(
    program: &str,
    args: &[&str],
    input: Option<&[u8]>,
    timeout: Duration,
    stop: Option<&Path>,
    verified_owner: Option<u32>,
) -> Result<Output> {
    let mut child_command = Command::new(program);
    child_command.args(args).env_clear();
    if let Some(uid) = verified_owner {
        child_command.env("SUDO_UID", uid.to_string());
    }
    let mut child = child_command
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .env("HOME", "/var/root")
        .env("LC_ALL", "C")
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("{program}: {e}"))?;
    let stdout = child.stdout.take().ok_or("Missing child stdout")?;
    let stderr = child.stderr.take().ok_or("Missing child stderr")?;
    let stdout_thread = thread::spawn(move || {
        let mut result = Vec::new();
        stdout
            .take(MAX_BYTES as u64 + 1)
            .read_to_end(&mut result)
            .map(|_| result)
    });
    let stderr_thread = thread::spawn(move || {
        let mut result = Vec::new();
        stderr
            .take(MAX_BYTES as u64 + 1)
            .read_to_end(&mut result)
            .map(|_| result)
    });
    if let Some(input) = input {
        let write = child
            .stdin
            .take()
            .ok_or("Missing child stdin")
            .and_then(|mut stdin| {
                stdin
                    .write_all(input)
                    .map_err(|_| "Cannot write child input")
            });
        if let Err(error) = write {
            let _ = child.kill();
            let _ = child.wait();
            return Err(error.into());
        }
    }
    let deadline = Instant::now() + timeout;
    let status = loop {
        let cancelled = stop.is_some_and(|path| {
            SIGNAL.load(Ordering::Relaxed) != 0
                || match fs::symlink_metadata(path) {
                    Ok(_) => true,
                    Err(error) => error.kind() != std::io::ErrorKind::NotFound,
                }
        });
        if cancelled {
            let _ = child.kill();
            let _ = child.wait();
            break Err("Smart DNS probe cancelled by STOP or signal".into());
        }
        match child.try_wait() {
            Ok(Some(status)) => break Ok(status),
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(20)),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                break Err(format!("{program}: timeout"));
            }
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                break Err(error.to_string());
            }
        }
    };
    let stdout = stdout_thread
        .join()
        .map_err(|_| "Child stdout reader failed")?
        .map_err(|e| e.to_string())?;
    let stderr = stderr_thread
        .join()
        .map_err(|_| "Child stderr reader failed")?
        .map_err(|e| e.to_string())?;
    let status = status?;
    if stdout.len() > MAX_BYTES || stderr.len() > MAX_BYTES {
        return Err("Privileged subprocess output exceeds size limit".into());
    }
    Ok(Output {
        code: status.code().unwrap_or(-1),
        success: status.success(),
        stdout,
        stderr,
    })
}
fn run(program: &str, args: &[&str], input: Option<&[u8]>, timeout: Duration) -> Result<Vec<u8>> {
    let output = try_run(program, args, input, timeout)?;
    if !output.success {
        return Err(format!(
            "{program}: {}",
            String::from_utf8_lossy(&output.stderr)
                .trim()
                .chars()
                .take(1000)
                .collect::<String>()
        ));
    }
    Ok(output.stdout)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn empty_dns_snapshot_finishes_deactivation_before_health_policy_and_surfaces_failure() {
        let called = std::cell::Cell::new(false);
        assert!(complete_empty_dns_snapshot(&[], || {
            called.set(true);
            Ok(())
        })
        .unwrap());
        assert!(called.get());
        // A nonempty service snapshot must not be disabled by this recovery path.
        assert!(!complete_empty_dns_snapshot(
            &["12345678-1234-1234-1234-1234567890ab".into()],
            || panic!("owned DNS must remain active")
        )
        .unwrap());
        assert!(complete_empty_dns_snapshot(&[], || Err("restore failed".into())).is_err());
    }

    #[test]
    fn stop_attempts_both_components_even_after_recovery_and_dns_failures() {
        let called = std::cell::RefCell::new(Vec::new());
        let error = finish_recovery(
            Err("damaged journal".into()),
            true,
            || {
                called.borrow_mut().push("dns");
                Err("DNS snapshot unavailable".into())
            },
            || {
                called.borrow_mut().push("vpn");
                Ok(())
            },
        )
        .unwrap_err();
        assert_eq!(*called.borrow(), ["dns", "vpn"]);
        assert!(error.contains("damaged journal"));
        assert!(error.contains("DNS snapshot unavailable"));
    }

    #[test]
    fn stop_interrupts_an_inflight_health_probe_before_the_network_timeout() {
        let path =
            std::env::temp_dir().join(format!("bez-native-dns-stop-test-{}", std::process::id()));
        let _ = fs::remove_file(&path);
        let trigger = path.clone();
        let writer = thread::spawn(move || {
            thread::sleep(Duration::from_millis(60));
            fs::write(trigger, b"stop").unwrap();
        });
        let started = Instant::now();
        let result = try_run_guarded(
            "/bin/sleep",
            &["10"],
            None,
            Duration::from_secs(2),
            Some(&path),
        );
        writer.join().unwrap();
        let _ = fs::remove_file(path);
        assert!(result.is_err());
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "STOP must interrupt the child while the DNS lock is held"
        );
    }
}

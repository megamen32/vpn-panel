//! Portable user-owned Xray proxy supervisor.
use super::guard::{read_source, GuardWatch};
use super::second::Second;
use bez_platform::runtime_update::hash_bytes;
use serde_json::{json, Value};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

static STOP: AtomicBool = AtomicBool::new(false);
#[cfg(unix)]
extern "C" fn signal_handler(_signal: i32) {
    STOP.store(true, Ordering::Relaxed);
}
#[cfg(windows)]
unsafe extern "system" fn console_handler(event: u32) -> i32 {
    if matches!(event, 0 | 1 | 2 | 5 | 6) {
        STOP.store(true, Ordering::Relaxed);
        1
    } else {
        0
    }
}
fn signals() -> Result<(), String> {
    STOP.store(false, Ordering::Relaxed);
    #[cfg(unix)]
    {
        for signal in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
            if unsafe { libc::signal(signal, signal_handler as *const () as libc::sighandler_t) }
                == libc::SIG_ERR
            {
                return Err("cannot install proxy stop handler".into());
            }
        }
    }
    #[cfg(windows)]
    {
        #[link(name = "Kernel32")]
        extern "system" {
            fn SetConsoleCtrlHandler(
                handler: Option<unsafe extern "system" fn(u32) -> i32>,
                add: i32,
            ) -> i32;
        }
        if unsafe { SetConsoleCtrlHandler(Some(console_handler), 1) } == 0 {
            return Err("cannot install proxy stop handler".into());
        }
    }
    Ok(())
}
struct ProxyLock {
    _file: fs::File,
}
impl ProxyLock {
    fn acquire(root: &Path) -> Result<Self, String> {
        let path = root.join("native-xray-proxy.lock");
        if let Ok(meta) = fs::symlink_metadata(&path) {
            if !meta.is_file() || meta.file_type().is_symlink() {
                return Err("unsafe proxy supervisor lock".into());
            }
        }
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            options.share_mode(0);
        }
        let file = options.open(path).map_err(|error| error.to_string())?;
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
                return Err("another proxy supervisor owns this configuration".into());
            }
        }
        Ok(Self { _file: file })
    }
}
struct RunningProxy {
    child: Child,
    state_path: PathBuf,
    #[cfg(windows)]
    job: Option<crate::windows_job::Job>,
}
impl RunningProxy {
    fn stop(&mut self) -> Result<(), String> {
        if self
            .child
            .try_wait()
            .map_err(|error| error.to_string())?
            .is_none()
        {
            self.child.kill().map_err(|error| error.to_string())?;
            self.child.wait().map_err(|error| error.to_string())?;
        }
        Ok(())
    }
}
impl Drop for RunningProxy {
    fn drop(&mut self) {
        let _ = self.stop();
        if let Ok(bytes) = fs::read(&self.state_path) {
            if let Ok(value) = serde_json::from_slice::<Value>(&bytes) {
                if value["pid"] == std::process::id() && value["childPid"] == self.child.id() {
                    let _ = fs::remove_file(&self.state_path);
                }
            }
        }
    }
}
/// Replaces a private file as a whole.
pub(super) fn write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if !meta.is_file() || meta.file_type().is_symlink() {
            return Err("unsafe proxy supervisor file".into());
        }
    }
    let root = path.parent().ok_or("missing proxy state directory")?;
    let temporary = root.join(format!(
        ".native-proxy-{}-{}.json",
        std::process::id(),
        now()?.as_nanos()
    ));
    let result = (|| -> std::io::Result<()> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&temporary)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&temporary, path)
    })();
    let _ = fs::remove_file(temporary);
    result.map_err(|error| error.to_string())
}
fn now() -> Result<Duration, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| error.to_string())
}
fn write_state(path: &Path, child: u32, revision: &str, past_tunnels: bool) -> Result<(), String> {
    let bytes = serde_json::to_vec(
        &json!({"schema":1,"backend":"native-proxy","pid":std::process::id(),
        "childPid":child,"configRevision":revision,"pastTunnels":past_tunnels,"startedAtUnixMs":now()?.as_millis()}),
    )
    .map_err(|error| error.to_string())?;
    write_private(path, &bytes)
}
/// macOS keeps the mark next to the client's folder, the other systems in it.
fn stop_mark(root: &Path) -> Option<PathBuf> {
    if cfg!(target_os = "macos") {
        Some(root.parent()?.join("BezCanary/STOP.json"))
    } else {
        Some(root.join("STOP.json"))
    }
}
/// A mark that cannot be read counts as set.
fn stop_latch(root: &Path) -> bool {
    stop_mark(root).is_none_or(|mark| {
        !fs::symlink_metadata(mark).is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
    })
}
/// Android has no services: the supervisor belongs to the program that has
/// started it and must not outlive it.
fn left_alone(parent: Option<u32>) -> bool {
    parent != self::parent()
}
fn parent() -> Option<u32> {
    #[cfg(target_os = "android")]
    return Some(std::os::unix::process::parent_id());
    #[cfg(not(target_os = "android"))]
    None
}
/// The network card with the internet, not counting anybody's tunnel.
#[cfg(target_os = "linux")]
fn card() -> Option<String> {
    let network = bez_platform::adapters::linux_network::observe();
    network["interface"].as_str().map(str::to_owned)
}
#[cfg(windows)]
fn card() -> Option<String> {
    bez_platform::adapters::windows_network::card()
}
#[cfg(any(target_os = "macos", target_os = "android"))]
fn card() -> Option<String> {
    None
}
#[cfg(not(target_os = "android"))]
/// Waits for the internet: without a card the engine's traffic would return
/// into the tunnel it carries.
fn wait_for_card(root: &Path) -> Option<String> {
    loop {
        if STOP.load(Ordering::Relaxed) || stop_latch(root) {
            return None;
        }
        if let Some(card) = card() {
            return Some(card);
        }
        thread::sleep(Duration::from_millis(500));
    }
}
/// The copy the engine reads while the full VPN is on, on Android always.
fn tunnel_copy(root: &Path, engine: &Value) -> Result<PathBuf, String> {
    let path = root.join("config-tunnel.json");
    let bytes = serde_json::to_vec(engine).map_err(|error| error.to_string())?;
    write_private(&path, &bytes)?;
    Ok(path)
}
/// No window on Windows, and on Linux no life after this program's own end.
/// Windows ends it through its job, launchd through the group of processes.
pub(super) fn tie(command: &mut Command) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x0800_0000);
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::unix::process::CommandExt;
        let parent = unsafe { libc::getpid() };
        unsafe {
            command.pre_exec(move || {
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::getppid() != parent {
                    libc::_exit(127);
                }
                Ok(())
            });
        }
    }
    #[cfg(target_os = "macos")]
    let _ = command;
}
/// `past_tunnels` ties the engine to the network card: the full VPN sends
/// everything else on this computer into the engine.
pub(super) fn run(binary: &Path, config: &Path, past_tunnels: bool) -> Result<i32, String> {
    signals()?;
    loop {
        if let Some(code) = keep(binary, config, past_tunnels)? {
            return Ok(code);
        }
    }
}
/// Keeps one engine. `None` asks for a new one: the network card has changed.
fn keep(binary: &Path, config: &Path, past_tunnels: bool) -> Result<Option<i32>, String> {
    #[cfg(unix)]
    {
        let uid = unsafe { libc::getuid() };
        // On a Linux server the owner of the client is often root itself.
        let foreign_root = uid == 0 && !cfg!(target_os = "linux");
        if foreign_root || unsafe { libc::geteuid() } != uid {
            return Err("proxy supervisor must run as the installing user".into());
        }
    }
    if !binary.is_absolute() || !config.is_absolute() {
        return Err("proxy supervisor paths must be absolute".into());
    }
    let root = config
        .parent()
        .ok_or("missing Xray configuration directory")?;
    let _lock = ProxyLock::acquire(root)?;
    if stop_latch(root) {
        return Err("manual STOP latch blocks Xray".into());
    }
    let source = read_source(config)?;
    let revision = hash_bytes(&source);
    let runtime: Value = serde_json::from_slice(&source).map_err(|error| error.to_string())?;
    #[cfg_attr(target_os = "android", allow(unused_mut))]
    let mut bound = None;
    #[cfg(not(target_os = "android"))]
    let mut effective = config.to_owned();
    #[cfg(not(target_os = "android"))]
    if past_tunnels {
        let Some(card) = wait_for_card(root) else {
            return Ok(Some(0));
        };
        effective = tunnel_copy(
            root,
            &bez_core::policy::full_tunnel::engine(&runtime, &card)?,
        )?;
        bound = Some(card);
    }
    #[cfg(target_os = "android")]
    let effective = {
        let engine = super::android_tun::engine(root, &runtime, past_tunnels)?;
        tunnel_copy(root, &engine)?
    };
    let parent = parent();
    let mut second = Second::beside(binary, root, &runtime, bound.as_deref());
    let mut command = Command::new(binary);
    command
        .args(["run", "-config"])
        .arg(&effective)
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    tie(&mut command);
    #[cfg(target_os = "android")]
    let _tunnel = past_tunnels
        .then(|| super::android_tun::hand_over(root, &mut command))
        .transpose()?;
    let mut owned = RunningProxy {
        child: command.spawn().map_err(|error| error.to_string())?,
        state_path: root.join("native-xray-proxy-state.json"),
        #[cfg(windows)]
        job: None,
    };
    #[cfg(windows)]
    {
        owned.job = Some(crate::windows_job::Job::own(&owned.child)?);
    }
    write_state(&owned.state_path, owned.child.id(), &revision, past_tunnels)?;
    let mut guard = GuardWatch::new(revision);
    let mut guard_checked = Instant::now()
        .checked_sub(Duration::from_secs(1))
        .unwrap_or_else(Instant::now);
    loop {
        if STOP.load(Ordering::Relaxed) || stop_latch(root) || left_alone(parent) {
            owned.stop()?;
            return Ok(Some(0));
        }
        if let Some(status) = owned.child.try_wait().map_err(|error| error.to_string())? {
            return Ok(Some(status.code().unwrap_or(1)));
        }
        if guard_checked.elapsed() >= Duration::from_secs(1) {
            second.iter_mut().for_each(Second::tick);
            guard.tick(binary, config, Some(&runtime), owned.child.id())?;
            guard_checked = Instant::now();
            // From Wi-Fi to a cable the engine has to follow; without any
            // network it waits for one to return.
            let now = bound.as_ref().and_then(|_| card());
            if now.is_some() && now != bound {
                owned.stop()?;
                return Ok(None);
            }
        }
        thread::sleep(Duration::from_millis(100));
    }
}
#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::{
        fs, thread,
        time::{Duration, Instant, SystemTime, UNIX_EPOCH},
    };
    #[test]
    fn watchdog_proxy_source_change_stops_owned_child_and_cleans_state() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("bez-proxy-watch-{}-{nonce}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let binary = root.join("fake-xray");
        fs::write(&binary, b"#!/bin/sh\nexec /bin/sleep 30\n").unwrap();
        fs::set_permissions(&binary, fs::Permissions::from_mode(0o700)).unwrap();
        let config = root.join("config.json");
        fs::write(&config, b"{\"routing\":{\"rules\":[]}}").unwrap();
        let state = root.join("native-xray-proxy-state.json");
        let monitor_state = state.clone();
        let changed = config.clone();
        let mutator = thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(3);
            while Instant::now() < deadline {
                if let Ok(bytes) = fs::read(&monitor_state) {
                    if let Ok(value) = serde_json::from_slice::<serde_json::Value>(&bytes) {
                        if let Some(pid) = value["childPid"].as_u64() {
                            fs::write(&changed, b"{\"routing\":{\"rules\":[]},\"changed\":true}")
                                .unwrap();
                            return Some(pid as i32);
                        }
                    }
                }
                thread::sleep(Duration::from_millis(20));
            }
            None
        });
        let result = run(&binary, &config, false);
        let child = mutator.join().unwrap();
        let state_remains = state.exists();
        let cleanup = fs::remove_dir_all(&root);
        assert!(result.unwrap_err().contains("source configuration changed"));
        let child = child.expect("supervisor published child identity");
        assert_eq!(
            unsafe { libc::kill(child, 0) },
            -1,
            "owned child must be reaped"
        );
        assert!(!state_remains, "owned state must be removed");
        cleanup.unwrap();
    }
}

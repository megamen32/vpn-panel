//! Portable user-owned Xray proxy supervisor.
use super::guard::{read_source, GuardWatch};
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
    job: Option<windows_job::Job>,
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
fn write_state(path: &Path, child: u32, revision: &str) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if !meta.is_file() || meta.file_type().is_symlink() {
            return Err("unsafe proxy supervisor state".into());
        }
    }
    let root = path.parent().ok_or("missing proxy state directory")?;
    let time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| error.to_string())?;
    let temporary = root.join(format!(
        ".native-proxy-{}-{}.json",
        std::process::id(),
        time.as_nanos()
    ));
    let result = (|| -> Result<(), String> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options
            .open(&temporary)
            .map_err(|error| error.to_string())?;
        let bytes = serde_json::to_vec(
            &json!({"schema":1,"backend":"native-proxy","pid":std::process::id(),
            "childPid":child,"configRevision":revision,"startedAtUnixMs":time.as_millis()}),
        )
        .map_err(|error| error.to_string())?;
        file.write_all(&bytes).map_err(|error| error.to_string())?;
        file.sync_all().map_err(|error| error.to_string())?;
        fs::rename(&temporary, path).map_err(|error| error.to_string())?;
        Ok(())
    })();
    let _ = fs::remove_file(temporary);
    result
}
fn stop_latch(_root: &Path) -> bool {
    #[cfg(target_os = "macos")]
    {
        let Some(parent) = _root.parent() else {
            return true;
        };
        match fs::symlink_metadata(parent.join("BezCanary/STOP.json")) {
            Ok(_) => true,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
            Err(_) => true,
        }
    }
    #[cfg(windows)]
    {
        match fs::symlink_metadata(_root.join("STOP.json")) {
            Ok(_) => true,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
            Err(_) => true,
        }
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        false
    }
}
pub(super) fn run(binary: &Path, config: &Path) -> Result<i32, String> {
    #[cfg(unix)]
    {
        let uid = unsafe { libc::getuid() };
        if uid == 0 || unsafe { libc::geteuid() } != uid {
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
    signals()?;
    let mut command = Command::new(binary);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x0800_0000);
    }
    command
        .args(["run", "-config"])
        .arg(config)
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    #[cfg(target_os = "linux")]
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
    let mut owned = RunningProxy {
        child: command.spawn().map_err(|error| error.to_string())?,
        state_path: root.join("native-xray-proxy-state.json"),
        #[cfg(windows)]
        job: None,
    };
    #[cfg(windows)]
    {
        owned.job = Some(windows_job::Job::own(&owned.child)?);
    }
    write_state(&owned.state_path, owned.child.id(), &revision)?;
    let mut guard = GuardWatch::new(revision);
    let mut guard_checked = Instant::now()
        .checked_sub(Duration::from_secs(1))
        .unwrap_or_else(Instant::now);
    loop {
        if STOP.load(Ordering::Relaxed) || stop_latch(root) {
            owned.stop()?;
            return Ok(0);
        }
        if let Some(status) = owned.child.try_wait().map_err(|error| error.to_string())? {
            return Ok(status.code().unwrap_or(1));
        }
        if guard_checked.elapsed() >= Duration::from_secs(1) {
            guard.tick(binary, config, Some(&runtime), owned.child.id())?;
            guard_checked = Instant::now();
        }
        thread::sleep(Duration::from_millis(100));
    }
}
#[cfg(windows)]
mod windows_job {
    use std::{ffi::c_void, os::windows::io::AsRawHandle, process::Child};
    type Handle = *mut c_void;
    #[repr(C)]
    #[derive(Default)]
    struct BasicLimits {
        process_time: i64,
        job_time: i64,
        flags: u32,
        min_working_set: usize,
        max_working_set: usize,
        active_processes: u32,
        affinity: usize,
        priority: u32,
        scheduling: u32,
    }
    #[repr(C)]
    #[derive(Default)]
    struct IoCounters {
        read_operations: u64,
        write_operations: u64,
        other_operations: u64,
        read_bytes: u64,
        write_bytes: u64,
        other_bytes: u64,
    }
    #[repr(C)]
    #[derive(Default)]
    struct ExtendedLimits {
        basic: BasicLimits,
        io: IoCounters,
        process_memory: usize,
        job_memory: usize,
        peak_process_memory: usize,
        peak_job_memory: usize,
    }
    #[link(name = "Kernel32")]
    extern "system" {
        fn CreateJobObjectW(attributes: *const c_void, name: *const u16) -> Handle;
        fn SetInformationJobObject(
            job: Handle,
            class: i32,
            information: *const c_void,
            size: u32,
        ) -> i32;
        fn AssignProcessToJobObject(job: Handle, process: Handle) -> i32;
        fn CloseHandle(handle: Handle) -> i32;
    }
    pub(super) struct Job(Handle);
    impl Job {
        pub(super) fn own(child: &Child) -> Result<Self, String> {
            let handle = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
            if handle.is_null() {
                return Err("cannot create owned proxy job".into());
            }
            let job = Self(handle);
            let mut limits = ExtendedLimits::default();
            limits.basic.flags = 0x2000;
            if unsafe {
                SetInformationJobObject(
                    handle,
                    9,
                    &limits as *const _ as *const c_void,
                    std::mem::size_of::<ExtendedLimits>() as u32,
                )
            } == 0
            {
                return Err("cannot bind proxy job lifetime".into());
            }
            if unsafe { AssignProcessToJobObject(handle, child.as_raw_handle()) } == 0 {
                return Err("cannot own proxy child process".into());
            }
            Ok(job)
        }
    }
    impl Drop for Job {
        fn drop(&mut self) {
            unsafe {
                CloseHandle(self.0);
            }
        }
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
        let result = run(&binary, &config);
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

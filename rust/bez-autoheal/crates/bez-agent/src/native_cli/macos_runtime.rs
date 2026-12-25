//! Rebind only an already-running, owned native core. Settings and network
//! selectors are outside this transaction; an inactive connection stays off.
use super::*;

#[derive(Clone, Debug, PartialEq)]
struct Process {
    program: String,
    arguments: Vec<String>,
    pid: u32,
}

#[derive(Clone, Debug, PartialEq)]
struct Job {
    bytes: Vec<u8>,
    document: Value,
    process: Option<Process>,
    loaded: bool,
    disabled: bool,
}

pub(super) struct Snapshot {
    before: Option<Job>,
    written: Option<Vec<u8>>,
    next_arguments: Option<Vec<String>>,
}

fn arguments(document: &Value) -> Result<Vec<String>> {
    if document["Label"] != LABEL {
        return Err("native runtime job has an unexpected owner label".into());
    }
    let args: Vec<String> = serde_json::from_value(document["ProgramArguments"].clone())?;
    if args.is_empty()
        || document
            .get("Program")
            .is_some_and(|program| program.as_str() != Some(&args[0]))
    {
        return Err("native runtime job has an unexpected executable".into());
    }
    Ok(args)
}

fn owned_arguments(args: &[String], root: &Path, store: &Path) -> Result<bool> {
    if args
        == [
            root.join("bin/xray").to_string_lossy(),
            "run".into(),
            "-config".into(),
            root.join("config.json").to_string_lossy(),
        ]
    {
        return Ok(false); // An unguarded engine has no native helper to adopt.
    }
    if args.len() != 4
        || !matches!(args[1].as_str(), "run" | "proxy")
        || Path::new(&args[2]) != root.join("bin/xray")
        || Path::new(&args[3]) != root.join("config.json")
    {
        return Err("native runtime job has foreign arguments".into());
    }
    let program = Path::new(&args[0]);
    let release = program
        .parent()
        .ok_or("native runtime release is missing")?;
    let name = release.file_name().and_then(|v| v.to_str()).unwrap_or("");
    let (hash, platform) = name.split_once('-').unwrap_or(("", ""));
    if program.file_name().and_then(|v| v.to_str()) != Some("bez-native-xray")
        || release.parent() != Some(store.join("releases").as_path())
        || hash.len() != 40
        || !hash
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        || !matches!(platform, "macos-arm64" | "macos-x64")
    {
        return Err("native runtime job is outside the owned immutable store".into());
    }
    Ok(true)
}

fn require_process(job: &Job, args: &[String]) -> Result<()> {
    if let Some(process) = &job.process {
        if process.pid == 0 || process.program != args[0] || process.arguments != args {
            return Err("loaded native runtime differs from the owned job".into());
        }
    }
    Ok(())
}

trait Control {
    fn observe(&mut self) -> Result<Option<Job>>;
    fn check_stop(&mut self) -> Result<()>;
    fn encode(&mut self, value: &Value) -> Result<Vec<u8>>;
    fn write(&mut self, bytes: &[u8]) -> Result<()>;
    fn stop(&mut self) -> Result<()>;
    fn start(&mut self, disabled: bool) -> Result<()>;
    fn verify(&mut self, args: &[String], previous_pid: Option<u32>) -> Result<()>;
}

fn apply(
    control: &mut impl Control,
    snapshot: &mut Snapshot,
    runner: &Path,
    root: &Path,
    store: &Path,
) -> Result<bool> {
    let Some(before) = &snapshot.before else {
        return Ok(false);
    };
    let args = arguments(&before.document)?;
    let native = owned_arguments(&args, root, store)?;
    require_process(before, &args)?;
    if !before.loaded || before.disabled && before.process.is_none() || !native {
        return Ok(false);
    }
    if before.process.is_none() {
        return Err("native consumer is loaded but not stably running".into());
    }
    if Path::new(&args[0]) == runner {
        return Ok(false);
    }
    control.check_stop()?;
    if control.observe()?.as_ref() != Some(before) {
        return Err("native consumer changed before adoption; preserved current owner".into());
    }
    let mut next = before.document.clone();
    let mut next_args = args;
    next_args[0] = runner
        .to_str()
        .ok_or("invalid native runtime path")?
        .to_owned();
    next["ProgramArguments"] = json!(next_args);
    if next.get("Program").is_some() {
        next["Program"] = json!(runner);
    }
    next["AbandonProcessGroup"] = json!(false);
    let bytes = control.encode(&next)?;
    control.check_stop()?;
    snapshot.written = Some(bytes.clone());
    snapshot.next_arguments = Some(next_args.clone());
    control.write(&bytes)?;
    let staged = control
        .observe()?
        .ok_or("native consumer disappeared before reload")?;
    if staged.bytes != bytes
        || staged.process != before.process
        || staged.disabled != before.disabled
    {
        return Err("native consumer changed before reload; preserved current owner".into());
    }
    control.stop()?;
    let stopped = control
        .observe()?
        .ok_or("native consumer plist disappeared after stop")?;
    if stopped.bytes != bytes || stopped.loaded || stopped.process.is_some() {
        return Err("native consumer did not stop with the staged owned job".into());
    }
    control.check_stop()?;
    control.start(before.disabled)?;
    control.verify(&next_args, before.process.as_ref().map(|v| v.pid))?;
    control.check_stop()?;
    Ok(true)
}

fn rollback(control: &mut impl Control, snapshot: &mut Snapshot) -> Result<()> {
    let (Some(before), Some(written)) = (&snapshot.before, &snapshot.written) else {
        return Ok(());
    };
    let current = control
        .observe()?
        .ok_or("native consumer disappeared during rollback")?;
    if current.bytes != *written && current.bytes != before.bytes {
        return Err("native consumer ownership changed; rollback preserved the new job".into());
    }
    let old_args = arguments(&before.document)?;
    if let Some(process) = &current.process {
        let known = process.program == old_args[0] && process.arguments == old_args
            || snapshot
                .next_arguments
                .as_ref()
                .is_some_and(|args| process.program == args[0] && process.arguments == *args);
        if !known {
            return Err("loaded native consumer ownership changed during rollback".into());
        }
    }
    if current == *before {
        snapshot.written = None;
        return Ok(());
    }
    control.stop()?;
    control.write(&before.bytes)?;
    if before.process.is_some() {
        // A STOP arriving during handoff is stronger than the previous On state.
        control.check_stop()?;
        control.start(before.disabled)?;
        control.verify(&old_args, None)?;
    }
    snapshot.written = None;
    Ok(())
}

pub(super) fn desktop_service_process(output: &str) -> Result<Option<Value>> {
    let Some(process) = parse_process(output)? else {
        return Ok(None);
    };
    let identity = process_identity(process.pid)?.ok_or("native GUI process disappeared")?;
    let executable = process_executable(process.pid)?;
    if process_identity(process.pid)?.as_ref() != Some(&identity) {
        return Err("native GUI process identity changed during observation".into());
    }
    Ok(Some(
        json!({"pid":process.pid,"identity":identity,"executable":executable,
        "program":process.program,"arguments":process.arguments}),
    ))
}

fn parse_process(output: &str) -> Result<Option<Process>> {
    let mut program = None;
    let mut pid = None;
    let mut state = None;
    let mut args = None;
    let field_depth = usize::from(
        output
            .lines()
            .next()
            .is_some_and(|line| line.trim_end().ends_with("= {")),
    );
    let mut depth = 0usize;
    let mut lines = output.lines();
    while let Some(line) = lines.next() {
        let line = line.trim();
        if line == "}" {
            depth = depth.saturating_sub(1);
            continue;
        }
        if depth != field_depth {
            if line.ends_with("= {") {
                depth += 1;
            }
            continue;
        }
        if let Some(value) = line.strip_prefix("program = ") {
            if program.replace(value.to_owned()).is_some() {
                return Err("ambiguous loaded native program".into());
            }
        } else if let Some(value) = line.strip_prefix("pid = ") {
            if pid.replace(value.parse::<u32>()?).is_some() {
                return Err("ambiguous loaded native PID".into());
            }
        } else if let Some(value) = line.strip_prefix("state = ") {
            if state.replace(value.to_owned()).is_some() {
                return Err("ambiguous loaded native state".into());
            }
        } else if line == "arguments = {" {
            let mut values = Vec::new();
            let mut closed = false;
            for value in lines.by_ref() {
                let value = value.trim();
                if value == "}" {
                    closed = true;
                    break;
                }
                values.push(value.to_owned());
            }
            if !closed || args.replace(values).is_some() {
                return Err("invalid loaded native arguments".into());
            }
        } else if line.ends_with("= {") {
            depth += 1;
        }
    }
    if pid.is_none() && state.as_deref() != Some("running") {
        return Ok(None);
    }
    if state.as_deref() != Some("running") {
        return Err("loaded native process is not in a stable running state".into());
    }
    Ok(Some(Process {
        program: program.ok_or("loaded native program is missing")?,
        arguments: args.ok_or("loaded native arguments are missing")?,
        pid: pid
            .filter(|pid| *pid != 0)
            .ok_or("loaded native PID is missing")?,
    }))
}

fn service_present(output: &ProcessResult) -> Result<bool> {
    if output.status == 0 {
        return Ok(true);
    }
    let missing = format!(
        "Could not find service \"{LABEL}\" in domain for user gui: {}",
        uid()
    );
    if output.status == 113
        && output.stdout.trim().is_empty()
        && output.stderr.lines().any(|line| line.trim() == missing)
    {
        return Ok(false);
    }
    Err(format!(
        "native launchd readback failed ({}): {}",
        output.status,
        output.stderr.chars().take(160).collect::<String>()
    )
    .into())
}

#[cfg(any(target_os = "macos", all(test, unix)))]
struct NativeControl {
    root: PathBuf,
    store: PathBuf,
    path: PathBuf,
}
#[cfg(any(target_os = "macos", all(test, unix)))]
impl NativeControl {
    fn new() -> Result<Self> {
        Ok(Self {
            root: state_dir()?,
            store: crate::runtime_cli::runtime_root()?,
            path: xray_job()?,
        })
    }
    fn launch(&self, args: &[&str]) -> Result<String> {
        checked(Path::new("/bin/launchctl"), args, None, 8)
    }
    fn target(&self) -> String {
        format!("gui/{}/{LABEL}", uid())
    }
}
#[cfg(any(target_os = "macos", all(test, unix)))]
impl Control for NativeControl {
    fn observe(&mut self) -> Result<Option<Job>> {
        let output = run(
            Path::new("/bin/launchctl"),
            &["print", &self.target()],
            None,
            4,
        )?;
        let loaded = service_present(&output)?;
        if !self.path.exists() {
            if loaded {
                return Err("loaded native consumer has no owned plist".into());
            }
            return Ok(None);
        }
        use std::os::unix::fs::MetadataExt;
        let metadata = fs::symlink_metadata(&self.path)?;
        if metadata.uid() != uid() || metadata.mode() & 0o022 != 0 {
            return Err("native consumer plist has unsafe ownership".into());
        }
        let bytes = read_file(&self.path, 65_536, false)?;
        let raw = checked(
            Path::new("/usr/bin/plutil"),
            &[
                "-convert",
                "json",
                "-o",
                "-",
                self.path.to_str().ok_or("invalid plist path")?,
            ],
            None,
            4,
        )?;
        let document: Value = serde_json::from_str(&raw)?;
        if read_file(&self.path, 65_536, false)? != bytes {
            return Err("native consumer changed during launchd readback".into());
        }
        let args = arguments(&document)?;
        if owned_arguments(&args, &self.root, &self.store)? {
            let release = Path::new(&args[0])
                .parent()
                .ok_or("missing native release")?;
            bez_platform::runtime_update::verify_bundle(release)?;
        }
        let process = if loaded {
            parse_process(&output.stdout)?
        } else {
            None
        };
        let disabled = desktop_service_disabled(
            &self.launch(&["print-disabled", &format!("gui/{}", uid())])?,
            LABEL,
        )?;
        Ok(Some(Job {
            bytes,
            document,
            process,
            loaded,
            disabled,
        }))
    }
    fn check_stop(&mut self) -> Result<()> {
        check_stop()
    }
    fn encode(&mut self, value: &Value) -> Result<Vec<u8>> {
        let temporary = self
            .root
            .join(format!(".native-adopt-{}.json", secure_token()?));
        atomic_write(&temporary, &serde_json::to_vec(value)?)?;
        let result = checked(
            Path::new("/usr/bin/plutil"),
            &[
                "-convert",
                "xml1",
                "-o",
                "-",
                temporary.to_str().ok_or("invalid temporary plist")?,
            ],
            None,
            4,
        );
        remove_if_exists(&temporary)?;
        Ok(result?.into_bytes())
    }
    fn write(&mut self, bytes: &[u8]) -> Result<()> {
        atomic_write(&self.path, bytes)
    }
    fn stop(&mut self) -> Result<()> {
        stop_daemon()
    }
    fn start(&mut self, disabled: bool) -> Result<()> {
        check_stop()?;
        if disabled {
            self.launch(&["enable", &self.target()])?;
        }
        let result = self.launch(&[
            "bootstrap",
            &format!("gui/{}", uid()),
            self.path.to_str().ok_or("invalid plist")?,
        ]);
        let restore_disabled = if disabled {
            self.launch(&["disable", &self.target()]).map(|_| ())
        } else {
            Ok(())
        };
        result?;
        restore_disabled
    }
    fn verify(&mut self, args: &[String], previous_pid: Option<u32>) -> Result<()> {
        wait_ports(&self.root)?;
        let job = self.observe()?.ok_or("adopted native job is missing")?;
        require_process(&job, args)?;
        let process = job.process.ok_or("adopted native process is not running")?;
        if Some(process.pid) == previous_pid {
            return Err("native runtime retained the previous process".into());
        }
        if args[1] == "run" {
            wait_native_interface(
                NATIVE_XRAY_READY_TIMEOUT,
                |remaining| native_interface_with_timeout(&self.root, remaining),
                check_stop,
                Instant::now,
                std::thread::sleep,
            )?;
        }
        check_stop()
    }
}

#[cfg(target_os = "macos")]
impl Snapshot {
    /// The executable the native job ran from when it was captured.
    pub(super) fn program(&self) -> Option<PathBuf> {
        self.before
            .as_ref()
            .and_then(|job| arguments(&job.document).ok())
            .and_then(|args| args.first().map(PathBuf::from))
    }
}
#[cfg(any(target_os = "macos", all(test, unix)))]
pub(super) fn capture() -> Result<Snapshot> {
    let before = NativeControl::new()?.observe()?;
    if let Some(job) = &before {
        require_process(job, &arguments(&job.document)?)?;
    }
    Ok(Snapshot {
        before,
        written: None,
        next_arguments: None,
    })
}
#[cfg(any(target_os = "macos", all(test, unix)))]
pub(super) fn reload(snapshot: &mut Snapshot) -> Result<()> {
    let mut control = NativeControl::new()?;
    let runner = native_runner()?;
    let root = control.root.clone();
    let store = control.store.clone();
    apply(&mut control, snapshot, &runner, &root, &store)?;
    Ok(())
}
#[cfg(any(target_os = "macos", all(test, unix)))]
pub(super) fn restore(snapshot: &mut Snapshot) -> Result<()> {
    rollback(&mut NativeControl::new()?, snapshot)
}

#[cfg(any(target_os = "macos", all(test, unix)))]
struct Worker {
    pid: u32,
    identity: String,
}
#[cfg(any(target_os = "macos", all(test, unix)))]
fn process_identity(pid: u32) -> Result<Option<String>> {
    let output = run(
        Path::new("/bin/ps"),
        &["-p", &pid.to_string(), "-o", "uid=", "-o", "lstart="],
        None,
        3,
    )?;
    parse_process_identity(&output)
}
fn parse_process_identity(output: &ProcessResult) -> Result<Option<String>> {
    if output.status == 1 && output.stdout.trim().is_empty() && output.stderr.trim().is_empty() {
        return Ok(None);
    }
    if output.status != 0 || output.stdout.trim().is_empty() || !output.stderr.trim().is_empty() {
        return Err("native updater process readback failed; exit is not confirmed".into());
    }
    let owner = output
        .stdout
        .split_whitespace()
        .next()
        .ok_or("updater process owner missing")?
        .parse::<u32>()?;
    if owner != uid() {
        return Err("native updater PID belongs to another user".into());
    }
    Ok(Some(output.stdout.trim().to_owned()))
}

#[cfg(target_os = "macos")]
fn process_executable(pid: u32) -> Result<PathBuf> {
    #[link(name = "proc")]
    unsafe extern "C" {
        fn proc_pidpath(pid: i32, buffer: *mut std::ffi::c_void, size: u32) -> i32;
    }
    let mut path = [0u8; 4096];
    let length = unsafe {
        proc_pidpath(
            i32::try_from(pid)?,
            path.as_mut_ptr().cast(),
            path.len() as u32,
        )
    };
    if length <= 0 {
        return Err("cannot authenticate the legacy updater executable".into());
    }
    let end = path
        .iter()
        .position(|byte| *byte == 0)
        .ok_or("invalid updater executable path")?;
    Ok(PathBuf::from(std::str::from_utf8(&path[..end])?))
}
#[cfg(all(test, not(target_os = "macos")))]
fn process_executable(pid: u32) -> Result<PathBuf> {
    Ok(fs::read_link(format!("/proc/{pid}/exe"))?)
}
fn updater_command(command: &str, executable: &Path, store: &Path, launcher: &Path) -> bool {
    [
        executable.to_string_lossy(),
        store.join("current/bez").to_string_lossy(),
        launcher.to_string_lossy(),
        "bez".into(),
    ]
    .into_iter()
    .any(|name| {
        ["upgrade", "auto-update run"]
            .into_iter()
            .any(|operation| command.trim() == format!("{name} {operation}"))
    })
}
fn stale_pid_receipt(
    worker: Option<&Worker>,
    observed: &Value,
    current: &Value,
    pid: u32,
    identity: &str,
) -> bool {
    worker.is_some_and(|worker| {
        worker.pid == pid && worker.identity != identity && current == observed
    })
}

#[cfg(any(target_os = "macos", all(test, unix)))]
fn observe_worker(pid: u32, store: &Path, journal: &Value) -> Result<Option<Worker>> {
    if pid == 0 || pid == std::process::id() {
        return Err("invalid legacy updater PID".into());
    }
    if let Some(identity) = process_identity(pid)? {
        let command = checked(
            Path::new("/bin/ps"),
            &["-ww", "-p", &pid.to_string(), "-o", "command="],
            None,
            3,
        )?;
        let executable = process_executable(pid)?;
        let launcher = home()?.join(".local/bin/bez");
        let release = executable
            .parent()
            .ok_or("legacy updater release is missing")?;
        let previous = journal["previous"].as_str().map(|value| store.join(value));
        let current = bez_platform::runtime_update::current_directory(store)?;
        let owned = executable.file_name().and_then(|v| v.to_str()) == Some("bez")
            && release.parent() == Some(store.join("releases").as_path())
            && (previous.as_deref() == Some(release) || current.as_deref() == Some(release));
        if !owned || !updater_command(&command, &executable, store, &launcher) {
            return Err("legacy updater process is not an owned update worker".into());
        }
        bez_platform::runtime_update::verify_bundle(release)?;
        if process_identity(pid)?.as_deref() != Some(identity.as_str()) {
            return Err("legacy updater process generation changed during capture".into());
        }
        return Ok(Some(Worker { pid, identity }));
    }
    Ok(None)
}

/// Captured before Web binds, while an older updater is still waiting for this
/// API. No core mutation is allowed until that actual worker has exited.
#[cfg(any(target_os = "macos", all(test, unix)))]
pub struct Reconciler {
    worker: Option<Worker>,
    observed: Option<Job>,
    observed_status: Value,
    blocked: Option<String>,
    done: bool,
    started: Instant,
}
#[cfg(any(target_os = "macos", all(test, unix)))]
impl Reconciler {
    pub fn observe() -> Self {
        let mut value = Self {
            worker: None,
            observed: None,
            observed_status: Value::Null,
            blocked: None,
            done: false,
            started: Instant::now(),
        };
        if let Err(error) = value.initialize() {
            value.blocked = Some(error.to_string());
        }
        value
    }
    fn receipt(state: &str, error: Option<&str>) -> Result<()> {
        atomic_write(
            &state_dir()?.join("runtime-consumer-status.json"),
            &serde_json::to_vec(&json!({
                "schema":"bez.runtime.consumers.v1", "sourceCommit":env!("BEZ_SOURCE_COMMIT"),
                "state":state, "error":error
            }))?,
        )
    }
    fn initialize(&mut self) -> Result<()> {
        let root = state_dir()?;
        let store = crate::runtime_cli::runtime_root()?;
        let journal = optional_json(&store.join("update-journal.json"), json!({}))?;
        let status = optional_json(&root.join("cli-update-status.json"), json!({}))?;
        self.observed_status = status.clone();
        if let Some(pid) = status["workerPid"].as_u64() {
            self.worker = observe_worker(u32::try_from(pid)?, &store, &journal)?;
        }
        let snapshot = capture()?;
        let runner = native_runner()?;
        let pending = if let Some(job) = &snapshot.before {
            owned_arguments(&arguments(&job.document)?, &root, &store)?
                && job.loaded
                && !(job.disabled && job.process.is_none())
                && job
                    .process
                    .as_ref()
                    .is_none_or(|p| Path::new(&p.program) != runner)
        } else {
            false
        };
        self.observed = snapshot.before;
        if !pending {
            self.done = true;
            return Self::receipt("ready", None);
        }
        // This independent receipt remains authoritative for H's UI even when
        // B writes its final 'updated' status after completing tray acceptance.
        Self::receipt("pending", None)?;
        if journal["phase"] == "activating" && self.worker.is_none() {
            return Err("legacy updater identity is unavailable; active consumer preserved".into());
        }
        Ok(())
    }
    pub fn poll(&mut self) {
        if self.done {
            return;
        }
        let result: Result<bool> = if let Some(error) = self.blocked.take() {
            Err(error.into())
        } else {
            self.step()
        };
        match result {
            Ok(false) => (),
            Ok(true) => {
                self.done = true;
            }
            Err(error) => {
                if let Err(receipt) = Self::receipt("error", Some(&error.to_string())) {
                    eprintln!("native consumer adoption failed: {error}; receipt: {receipt}");
                }
                self.done = true;
            }
        }
    }
    fn step(&mut self) -> Result<bool> {
        if !self.worker_finished()? {
            return Ok(false);
        }
        let store = crate::runtime_cli::runtime_root()?;
        let current = bez_platform::runtime_update::current_manifest(&store)?;
        if current
            .as_ref()
            .is_none_or(|m| m.source_commit != env!("BEZ_SOURCE_COMMIT"))
        {
            return Ok(true); // The old updater rolled back; this Web is obsolete.
        }
        if check_stop().is_err() {
            Self::receipt(
                "paused",
                Some("runtime consumer adoption is paused by the STOP guard"),
            )?;
            return Ok(true);
        }
        let status = optional_json(&state_dir()?.join("cli-update-status.json"), json!({}))?;
        if let Some(pid) = status["workerPid"].as_u64() {
            let pid = u32::try_from(pid)?;
            if let Some(identity) = process_identity(pid)? {
                let stale_reused_pid = stale_pid_receipt(
                    self.worker.as_ref(),
                    &self.observed_status,
                    &status,
                    pid,
                    &identity,
                );
                if !stale_reused_pid {
                    let journal = optional_json(&store.join("update-journal.json"), json!({}))?;
                    if observe_worker(pid, &store, &journal)?.is_some() {
                        return Ok(false);
                    }
                }
            }
            // The exact captured generation has exited. A stale receipt that
            // mentions its now-reused numeric PID is not a new updater.
        } else if matches!(status["state"].as_str(), Some("checking" | "updating")) {
            return Err(
                "native updater status has no verifiable worker; consumer preserved".into(),
            );
        }
        // The only lock order is native operation -> store, shared by install,
        // recovery and this bridge. The store acquisition is nonblocking.
        let Some(_native_lock) = RuntimeLock::try_acquire(&state_dir()?)? else {
            return Ok(false);
        };
        let mut snapshot = capture()?;
        if snapshot
            .before
            .as_ref()
            .is_some_and(|job| job.loaded && !job.disabled && job.process.is_none())
        {
            if self.started.elapsed() < Duration::from_secs(30) {
                return Ok(false);
            }
            return Err(
                "native consumer stayed loaded without a stable running process; preserved its job"
                    .into(),
            );
        }
        let accepted = bez_platform::runtime_update::with_committed_current(
            &store,
            env!("BEZ_SOURCE_COMMIT"),
            |directory| {
                (|| -> Result<()> {
                check_stop()?;
                let current = &snapshot.before;
                if current.as_ref().is_none_or(|job| !job.loaded || job.disabled && job.process.is_none()) {
                    Self::receipt("ready", None)?; // Explicit Off wins; never restart it.
                    crate::runtime_cli::complete_consumer_adoption(&bez_platform::runtime_update::verify_bundle(directory)?, &self.observed_status)?;
                    return Ok(());
                }
                if current.as_ref().is_some_and(|job| job.process.is_none()) {
                    return Err("native consumer is still loaded but not running".into());
                }
                let same = current == &self.observed || self.observed.as_ref().is_some_and(|before| {
                    before.loaded && before.process.is_none() && current.as_ref().is_some_and(|now| {
                        now.bytes == before.bytes && now.document == before.document && now.disabled == before.disabled
                    })
                });
                if !same {
                    return Err("native consumer changed while the older updater was finishing; preserved current owner".into());
                }
                let manifest = bez_platform::runtime_update::verify_bundle(directory)?;
                crate::runtime_cli::verify_privileged_runtime(&manifest, directory)?;
                if let Err(error) = reload(&mut snapshot) {
                    let restored = restore(&mut snapshot);
                    return Err(match restored {
                        Ok(()) => format!("native consumer adoption failed; previous owned consumer restored: {error}"),
                        Err(restore) => format!("native consumer adoption failed: {error}; rollback failed: {restore}"),
                    }.into());
                }
                Self::receipt("ready", None)?;
                crate::runtime_cli::complete_consumer_adoption(&manifest, &self.observed_status)?;
                Ok(())
            })().map_err(|error| error.to_string())
            },
        )?;
        Ok(accepted.is_some())
    }
    fn worker_finished(&self) -> Result<bool> {
        Ok(match &self.worker {
            Some(worker) => {
                process_identity(worker.pid)?.as_deref() != Some(worker.identity.as_str())
            }
            None => true,
        })
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn desktop_gui_process_observation_binds_actual_identity_and_executable() {
        let pid = std::process::id();
        let executable = process_executable(pid).unwrap();
        let text = format!(
            "gui/501/fixture = {{\n state = running\n program = {}\n arguments = {{\n {}\n }}\n pid = {pid}\n}}\n",
            executable.display(), executable.display()
        );
        let observed = desktop_service_process(&text).unwrap().unwrap();
        assert_eq!(observed["pid"], pid);
        assert_eq!(
            observed["identity"],
            process_identity(pid).unwrap().unwrap()
        );
        assert_eq!(observed["executable"], json!(executable));
        assert_eq!(observed["arguments"], json!([executable]));
        assert!(desktop_service_process("state = running\npid = 0\n").is_err());
    }
    use super::*;
    fn paths() -> (PathBuf, PathBuf, PathBuf, PathBuf) {
        let root = PathBuf::from("/Users/test/Library/Application Support/BezVPN");
        let store = PathBuf::from("/Users/test/.local/lib/bez-rust");
        let old = store.join(format!(
            "releases/{}-macos-arm64/bez-native-xray",
            "a".repeat(40)
        ));
        let new = store.join(format!(
            "releases/{}-macos-arm64/bez-native-xray",
            "b".repeat(40)
        ));
        (root, store, old, new)
    }
    fn job(mode: &str) -> Job {
        let (root, _, old, _) = paths();
        let args = vec![
            old.to_str().unwrap().to_owned(),
            mode.into(),
            root.join("bin/xray").to_str().unwrap().into(),
            root.join("config.json").to_str().unwrap().into(),
        ];
        let document = json!({"Label":LABEL,"ProgramArguments":args,"KeepAlive":true,"RunAtLoad":true,"AbandonProcessGroup":false,"OtherSetting":"preserved"});
        Job {
            bytes: serde_json::to_vec(&document).unwrap(),
            document,
            process: Some(Process {
                program: args[0].clone(),
                arguments: args,
                pid: 42,
            }),
            loaded: true,
            disabled: false,
        }
    }
    struct Fake {
        job: Option<Job>,
        events: Vec<&'static str>,
        stopped: bool,
        fail_start: bool,
        stop_after_stop: bool,
        next_pid: u32,
    }
    impl Fake {
        fn new(job: Job) -> Self {
            Self {
                job: Some(job),
                events: vec![],
                stopped: false,
                fail_start: false,
                stop_after_stop: false,
                next_pid: 43,
            }
        }
    }
    impl Control for Fake {
        fn observe(&mut self) -> Result<Option<Job>> {
            Ok(self.job.clone())
        }
        fn check_stop(&mut self) -> Result<()> {
            if self.stopped {
                Err("STOP".into())
            } else {
                Ok(())
            }
        }
        fn encode(&mut self, value: &Value) -> Result<Vec<u8>> {
            Ok(serde_json::to_vec(value)?)
        }
        fn write(&mut self, bytes: &[u8]) -> Result<()> {
            self.events.push("write");
            let job = self.job.as_mut().unwrap();
            job.bytes = bytes.into();
            job.document = serde_json::from_slice(bytes)?;
            Ok(())
        }
        fn stop(&mut self) -> Result<()> {
            self.events.push("stop");
            let job = self.job.as_mut().unwrap();
            job.process = None;
            job.loaded = false;
            if self.stop_after_stop {
                self.stopped = true;
            }
            Ok(())
        }
        fn start(&mut self, disabled: bool) -> Result<()> {
            self.events.push("start");
            if std::mem::take(&mut self.fail_start) {
                return Err("start failed".into());
            }
            let job = self.job.as_mut().unwrap();
            let args = arguments(&job.document)?;
            job.process = Some(Process {
                program: args[0].clone(),
                arguments: args,
                pid: self.next_pid,
            });
            self.next_pid += 1;
            job.disabled = disabled;
            job.loaded = true;
            Ok(())
        }
        fn verify(&mut self, args: &[String], previous_pid: Option<u32>) -> Result<()> {
            self.events.push("verify");
            let job = self.job.as_ref().unwrap();
            require_process(job, args)?;
            assert_ne!(job.process.as_ref().map(|p| p.pid), previous_pid);
            Ok(())
        }
    }
    fn snapshot(job: &Job) -> Snapshot {
        Snapshot {
            before: Some(job.clone()),
            written: None,
            next_arguments: None,
        }
    }
    #[test]
    fn mac_runtime_adopts_owned_proxy_and_tun_without_changing_settings() {
        let (root, store, _, new) = paths();
        for mode in ["proxy", "run"] {
            let before = job(mode);
            let mut saved = snapshot(&before);
            let mut control = Fake::new(before.clone());
            assert!(apply(&mut control, &mut saved, &new, &root, &store).unwrap());
            let after = control.job.as_ref().unwrap();
            assert_eq!(after.document["ProgramArguments"][1], mode);
            assert_eq!(after.document["OtherSetting"], "preserved");
            assert_eq!(
                after.process.as_ref().unwrap().program,
                new.to_str().unwrap()
            );
            assert_eq!(control.events, ["write", "stop", "start", "verify"]);
            rollback(&mut control, &mut saved).unwrap();
            assert_eq!(control.job.as_ref().unwrap().bytes, before.bytes);
            assert_eq!(control.job.as_ref().unwrap().document, before.document);
            assert_eq!(
                control
                    .job
                    .as_ref()
                    .unwrap()
                    .process
                    .as_ref()
                    .unwrap()
                    .arguments,
                before.process.unwrap().arguments
            );
        }
    }
    #[test]
    fn mac_runtime_does_not_start_off_or_disabled_jobs() {
        let (root, store, _, new) = paths();
        for disabled in [false, true] {
            let mut before = job("proxy");
            before.process = None;
            before.loaded = false;
            before.disabled = disabled;
            let mut saved = snapshot(&before);
            let mut control = Fake::new(before.clone());
            assert!(!apply(&mut control, &mut saved, &new, &root, &store).unwrap());
            assert_eq!(control.job, Some(before));
            assert!(control.events.is_empty());
        }
    }
    #[test]
    fn mac_runtime_loaded_transition_is_not_reported_as_off_or_adopted() {
        let (root, store, _, new) = paths();
        let mut before = job("proxy");
        before.process = None;
        let mut saved = snapshot(&before);
        let mut control = Fake::new(before.clone());
        assert!(apply(&mut control, &mut saved, &new, &root, &store).is_err());
        assert_eq!(control.job, Some(before));
        assert!(control.events.is_empty());
    }
    #[test]
    fn mac_runtime_bridge_waits_for_the_actual_legacy_worker_to_exit() {
        let mut child = Command::new("/bin/sleep").arg("30").spawn().unwrap();
        let pid = child.id();
        let identity = process_identity(pid).unwrap().unwrap();
        let reconciler = Reconciler {
            worker: Some(Worker { pid, identity }),
            observed: None,
            observed_status: Value::Null,
            blocked: None,
            done: false,
            started: Instant::now(),
        };
        assert!(
            !reconciler.worker_finished().unwrap(),
            "null status alone must not imply worker exit"
        );
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(reconciler.worker_finished().unwrap());
    }
    #[test]
    fn mac_runtime_worker_accepts_public_path_argv_only_with_an_authenticated_executable() {
        let (_, store, old, _) = paths();
        let executable = old.with_file_name("bez");
        let launcher = PathBuf::from("/Users/test/.local/bin/bez");
        for argv0 in [
            "bez".to_owned(),
            launcher.to_str().unwrap().to_owned(),
            store.join("current/bez").to_str().unwrap().to_owned(),
            executable.to_str().unwrap().to_owned(),
        ] {
            assert!(updater_command(
                &format!("{argv0} upgrade"),
                &executable,
                &store,
                &launcher
            ));
            assert!(updater_command(
                &format!("{argv0} auto-update run"),
                &executable,
                &store,
                &launcher
            ));
        }
        for command in [
            "bez serve",
            "bez --foreign upgrade",
            "/tmp/bez upgrade",
            "bez upgrade extra",
        ] {
            assert!(!updater_command(command, &executable, &store, &launcher));
        }
        assert!(process_executable(std::process::id())
            .unwrap()
            .is_absolute());
    }
    #[test]
    fn mac_runtime_stale_pid_reuse_does_not_wait_for_an_unrelated_generation() {
        let worker = Worker {
            pid: 42,
            identity: "old generation".into(),
        };
        let observed = json!({"workerPid":42,"state":"updating","checkedAt":"old"});
        assert!(stale_pid_receipt(
            Some(&worker),
            &observed,
            &observed,
            42,
            "new generation"
        ));
        assert!(!stale_pid_receipt(
            Some(&worker),
            &observed,
            &observed,
            42,
            "old generation"
        ));
        let newer = json!({"workerPid":42,"state":"checking","checkedAt":"new"});
        assert!(!stale_pid_receipt(
            Some(&worker),
            &observed,
            &newer,
            42,
            "new generation"
        ));
        assert!(!stale_pid_receipt(
            Some(&worker),
            &observed,
            &observed,
            43,
            "new generation"
        ));
    }
    #[test]
    fn mac_runtime_native_lock_contention_is_a_nonblocking_deferral() {
        let root = std::env::temp_dir().join(format!(
            "bez-mac-lock-{}-{}",
            std::process::id(),
            secure_token().unwrap()
        ));
        fs::create_dir(&root).unwrap();
        let first = RuntimeLock::acquire(&root).unwrap();
        let start = Instant::now();
        assert!(RuntimeLock::try_acquire(&root).unwrap().is_none());
        assert!(start.elapsed() < Duration::from_secs(1));
        drop(first);
        drop(RuntimeLock::try_acquire(&root).unwrap().unwrap());
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn mac_runtime_failed_start_restores_the_exact_previous_owned_job() {
        let (root, store, _, new) = paths();
        let mut before = job("run");
        before.disabled = true;
        let mut saved = snapshot(&before);
        let mut control = Fake::new(before.clone());
        control.fail_start = true;
        assert!(apply(&mut control, &mut saved, &new, &root, &store).is_err());
        rollback(&mut control, &mut saved).unwrap();
        assert_eq!(control.job.as_ref().unwrap().bytes, before.bytes);
        assert!(control.job.as_ref().unwrap().disabled);
        assert_eq!(
            control
                .job
                .as_ref()
                .unwrap()
                .process
                .as_ref()
                .unwrap()
                .arguments,
            before.process.unwrap().arguments
        );
    }
    #[test]
    fn mac_runtime_stop_during_handoff_restores_bytes_without_resuming_the_connection() {
        let (root, store, _, new) = paths();
        let before = job("run");
        let mut saved = snapshot(&before);
        let mut control = Fake::new(before.clone());
        control.stop_after_stop = true;
        assert!(apply(&mut control, &mut saved, &new, &root, &store).is_err());
        assert!(rollback(&mut control, &mut saved).is_err());
        assert_eq!(control.job.as_ref().unwrap().bytes, before.bytes);
        assert!(control.job.as_ref().unwrap().process.is_none());
        assert!(!control.events.contains(&"start"));
    }
    #[test]
    fn mac_runtime_preserves_foreign_job_changes_and_stop() {
        let (root, store, _, new) = paths();
        let before = job("proxy");
        for kind in ["stop", "arguments", "pid", "foreign"] {
            let mut saved = snapshot(&before);
            let mut control = Fake::new(before.clone());
            match kind {
                "stop" => control.stopped = true,
                "arguments" => {
                    control.job.as_mut().unwrap().document["ProgramArguments"][2] =
                        json!("/foreign/xray")
                }
                "pid" => control.job.as_mut().unwrap().process.as_mut().unwrap().pid = 99,
                _ => control.job.as_mut().unwrap().bytes = b"foreign plist".into(),
            }
            assert!(apply(&mut control, &mut saved, &new, &root, &store).is_err());
            assert!(control.events.is_empty());
        }
        let mut saved = snapshot(&before);
        let mut control = Fake::new(before);
        apply(&mut control, &mut saved, &new, &root, &store).unwrap();
        control.job.as_mut().unwrap().bytes = b"third party".into();
        let count = control.events.len();
        assert!(rollback(&mut control, &mut saved).is_err());
        assert_eq!(control.events.len(), count);
    }
    #[test]
    fn mac_runtime_rejects_foreign_loaded_executable_and_namespace() {
        let (root, store, _, _) = paths();
        let mut owned = job("proxy");
        let args = arguments(&owned.document).unwrap();
        assert!(owned_arguments(&args, &root, &store).unwrap());
        owned.process.as_mut().unwrap().program = "/tmp/bez-native-xray".into();
        assert!(require_process(&owned, &args).is_err());
        for index in [0, 1, 2, 3] {
            let mut forged = args.clone();
            forged[index] = "foreign".into();
            assert!(owned_arguments(&forged, &root, &store).is_err());
        }
    }
    #[test]
    fn mac_runtime_launchctl_readback_requires_actual_owned_process_arguments() {
        let (_, _, old, _) = paths();
        let value=format!("state = running\nprogram = {}\narguments = {{\n{}\nproxy\nengine\nconfig\n}}\npid = 42\n",old.display(),old.display());
        let parsed = parse_process(&value).unwrap().unwrap();
        assert_eq!(parsed.pid, 42);
        assert_eq!(parsed.arguments.len(), 4);
        assert!(parse_process(&value.replace("pid = 42", "pid = 0")).is_err());
        assert!(parse_process(&format!("{value}program = foreign\n")).is_err());
        assert_eq!(parse_process("state = not running\n").unwrap(), None);
        let nested =
            format!("service = {{\n{value}resource coalition = {{\nstate = active\n}}\n}}\n");
        assert_eq!(parse_process(&nested).unwrap().unwrap().pid, 42);
    }
    #[test]
    fn mac_runtime_readback_errors_are_not_worker_exit_or_off() {
        let output = |status, stdout: &str, stderr: &str| ProcessResult {
            status,
            stdout: stdout.into(),
            stderr: stderr.into(),
        };
        assert_eq!(parse_process_identity(&output(1, "", "")).unwrap(), None);
        for result in [
            output(1, "", "permission denied"),
            output(127, "", "ps missing"),
            output(0, "", ""),
        ] {
            assert!(parse_process_identity(&result).is_err());
        }
        let missing = format!(
            "Bad request.\nCould not find service \"{LABEL}\" in domain for user gui: {}\n",
            uid()
        );
        assert!(!service_present(&output(113, "", &missing)).unwrap());
        for result in [
            output(1, "", "not authorized"),
            output(113, "", "wrong service"),
            output(127, "", "launchctl missing"),
        ] {
            assert!(service_present(&result).is_err());
        }
    }
}

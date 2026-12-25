//! The administrator's part of the system proxy on a Mac. macOS may take its
//! time or never answer, so the change itself is made by a short-lived worker,
//! and a supervisor bounds it, checks it and takes it back when it went wrong.
//! What is asked for is written down first: a change that nobody waits for any
//! more may still come true, and has to be recognised then.
use bez_core::policy::mac_proxy::{
    is_identifier, matches, take_back, turn_off, turn_on, Action, Journal, Mode, Pending, Plan,
    Snapshot, State, JOURNAL,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicI32, AtomicU64, Ordering};
use std::thread::sleep;
use std::time::{Duration, Instant};

pub const PROTOCOL: &str = "bez.proxy-control.v1";
const PROGRESS: &str = "bez.proxy-worker.progress.v1";
pub const BUDGET: Duration = Duration::from_secs(8);
const LARGEST_JOURNAL: u64 = 1024 * 1024;
const LONGEST_REQUEST: u64 = 4096;

#[derive(Clone, Debug, PartialEq)]
pub struct Failure {
    pub code: String,
    pub stage: String,
    pub native: Option<i64>,
}
pub type Result<T> = std::result::Result<T, Failure>;

pub fn failure(code: &str, stage: &str) -> Failure {
    Failure {
        code: code.into(),
        stage: stage.into(),
        native: None,
    }
}
fn system(code: &'static str, stage: &'static str) -> impl Fn(std::io::Error) -> Failure {
    move |error| Failure {
        native: error.raw_os_error().map(i64::from),
        ..failure(code, stage)
    }
}
fn require(condition: bool, code: &str, stage: &str) -> Result<()> {
    condition.then_some(()).ok_or_else(|| failure(code, stage))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Task {
    Look,
    On(Mode, u16),
    Off,
}
#[derive(Clone, Debug, PartialEq)]
pub struct Request {
    pub id: String,
    pub task: Task,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Asked {
    schema: String,
    request_id: String,
    mode: Option<Mode>,
    port: Option<u16>,
}
impl Request {
    /// The input never names a person, a path, a program or a network.
    pub fn read(action: &str, input: &[u8]) -> Result<Self> {
        let refused = || failure("invalid_request", "request");
        if input.is_empty() && action != "proxy-on" {
            let task = task(action, None, None).ok_or_else(refused)?;
            return Ok(Self {
                id: identifier(),
                task,
            });
        }
        let asked = serde_json::from_slice::<Asked>(input).map_err(|_| refused())?;
        let task = task(action, asked.mode, asked.port).ok_or_else(refused)?;
        let sound = asked.schema == PROTOCOL
            && is_identifier(&asked.request_id)
            && input.len() as u64 <= LONGEST_REQUEST;
        sound.then_some(()).ok_or_else(refused)?;
        Ok(Self {
            id: asked.request_id,
            task,
        })
    }
    pub fn action(&self) -> &'static str {
        match self.task {
            Task::Look => "proxy-capabilities",
            Task::On(..) => "proxy-on",
            Task::Off => "proxy-off",
        }
    }
    fn json(&self) -> Value {
        let mut value = json!({"schema": PROTOCOL, "requestId": self.id});
        if let Task::On(mode, port) = self.task {
            value["mode"] = json!(mode);
            value["port"] = json!(port);
        }
        value
    }
}
fn task(action: &str, mode: Option<Mode>, port: Option<u16>) -> Option<Task> {
    match (action, mode, port) {
        ("proxy-capabilities", None, None) => Some(Task::Look),
        ("proxy-off", None, None) => Some(Task::Off),
        ("proxy-on", Some(mode @ (Mode::Http | Mode::Socks)), Some(port)) if port >= 1024 => {
            Some(Task::On(mode, port))
        }
        _ => None,
    }
}
fn identifier() -> String {
    let mut bytes = [0; 16];
    if File::open("/dev/urandom")
        .and_then(|mut source| source.read_exact(&mut bytes))
        .is_err()
    {
        bytes[..4].copy_from_slice(&std::process::id().to_be_bytes());
    }
    let hex = bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .concat();
    [
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..],
    ]
    .join("-")
}

/// How the journal looks as bytes: a property list on a Mac.
#[derive(Clone, Copy)]
pub struct Codec {
    pub write: fn(&Value) -> std::result::Result<Vec<u8>, String>,
    pub read: fn(&[u8]) -> std::result::Result<Value, String>,
}
/// The journal of one person, in a folder that only the administrator opens.
#[derive(Clone)]
pub struct Store {
    pub uid: u32,
    /// `ROOT/UID/journal.plist`
    pub root: PathBuf,
    pub owner: u32,
    /// Folders above it that nobody else may change.
    pub above: Vec<PathBuf>,
    /// While this file is there, nothing is turned on.
    pub stop: PathBuf,
    pub codec: Codec,
}
static NUMBER: AtomicU64 = AtomicU64::new(0);

impl Store {
    fn folder(&self) -> PathBuf {
        self.root.join(self.uid.to_string())
    }
    fn file(&self) -> PathBuf {
        self.folder().join("journal.plist")
    }
    /// A doubt counts as a stop.
    pub fn stopped(&self) -> bool {
        match self.stop.symlink_metadata() {
            Ok(_) => true,
            Err(error) => !matches!(error.raw_os_error(), Some(libc::ENOENT | libc::ENOTDIR)),
        }
    }
    fn trusted(&self) -> Result<()> {
        let folder = |path: &Path, private: bool| {
            let meta = path
                .symlink_metadata()
                .map_err(system("component_not_installed", "journal_path"))?;
            let sound = meta.is_dir()
                && meta.uid() == self.owner
                && meta.mode() & 0o022 == 0
                && (!private || meta.mode() & 0o777 == 0o700);
            require(sound, "untrusted_journal_path", "journal_path")
        };
        self.above.iter().try_for_each(|path| folder(path, false))?;
        folder(&self.root, true)?;
        folder(&self.folder(), true)
    }
    fn open(&self, path: &Path, options: &mut OpenOptions) -> Result<File> {
        let file = options
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .mode(0o600)
            .open(path)
            .map_err(system("untrusted_journal_path", "journal_open"))?;
        let meta = file
            .metadata()
            .map_err(system("untrusted_journal_path", "journal_owner"))?;
        let sound = meta.is_file()
            && meta.uid() == self.owner
            && meta.mode() & 0o777 == 0o600
            && meta.nlink() == 1;
        require(sound, "untrusted_journal_path", "journal_owner")?;
        Ok(file)
    }
    /// One change at a time. The lock goes with the file.
    fn lock(&self) -> Result<File> {
        self.trusted()?;
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true);
        let file = self.open(&self.folder().join("control.lock"), &mut options)?;
        let free = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0;
        require(free, "operation_busy", "journal_lock")?;
        Ok(file)
    }
    fn exists(&self) -> Result<bool> {
        match self.file().symlink_metadata() {
            Ok(_) => Ok(true),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(system("untrusted_journal_path", "journal_read")(error)),
        }
    }
    pub fn load(&self) -> Result<Journal> {
        self.trusted()?;
        if !self.exists()? {
            return Ok(Journal::new(self.uid));
        }
        let file = self.open(&self.file(), OpenOptions::new().read(true))?;
        let mut bytes = Vec::new();
        file.take(LARGEST_JOURNAL + 1)
            .read_to_end(&mut bytes)
            .map_err(system("journal_io", "journal_read"))?;
        let damaged = || failure("invalid_journal", "journal_decode");
        let short = bytes.len() as u64 <= LARGEST_JOURNAL;
        let value = short.then(|| (self.codec.read)(&bytes).ok()).flatten();
        value
            .and_then(|value| serde_json::from_value::<Journal>(value).ok())
            .filter(|journal| journal.sound(self.uid))
            .ok_or_else(damaged)
    }
    pub fn save(&self, journal: &Journal) -> Result<()> {
        self.trusted()?;
        let damaged = |_| failure("invalid_journal", "journal_write");
        let bytes = serde_json::to_value(journal)
            .map_err(|error| error.to_string())
            .and_then(|value| (self.codec.write)(&value))
            .map_err(damaged)?;
        let sound = journal.sound(self.uid) && bytes.len() as u64 <= LARGEST_JOURNAL;
        require(sound, "invalid_journal", "journal_write")?;
        if self.exists()? {
            self.open(&self.file(), OpenOptions::new().read(true))?;
        }
        let half = self.folder().join(format!(
            ".journal-{}-{}",
            std::process::id(),
            NUMBER.fetch_add(1, Ordering::Relaxed)
        ));
        let written = self.replace(&half, &bytes);
        if written.is_err() {
            let _ = fs::remove_file(&half);
        }
        written.map_err(system("journal_io", "journal_sync"))
    }
    fn replace(&self, half: &Path, bytes: &[u8]) -> std::io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(half)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(half, self.file())?;
        File::open(self.folder())?.sync_all()
    }
    fn keep_intent(&self, request: &str) -> Result<()> {
        let mut journal = self.load()?;
        let room = journal.keep_intent(request);
        require(room, "recovery_journal_full", "retain-uncertain-intent")?;
        self.save(&journal)
    }
}
/// The folders of a journal, as the installation makes them.
pub fn prepare(root: &Path, uid: u32) -> std::io::Result<()> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(root.join(uid.to_string()))
}

/// The network settings of macOS.
pub trait Network {
    fn read(&mut self) -> Result<Snapshot>;
    fn lock(&mut self) -> Result<()>;
    fn unlock(&mut self);
    /// Writes only when everything still is as the plan has found it. `veto` is
    /// asked again right before and after every step that cannot be taken back.
    fn write(&mut self, plan: &Plan, veto: &dyn Fn() -> bool) -> Result<()>;
    /// What a program that has just been started would see.
    fn verify(&mut self) -> Result<Snapshot>;
}
struct Locked<'a, N: Network>(&'a mut N);
impl<'a, N: Network> Locked<'a, N> {
    fn new(network: &'a mut N) -> Result<Self> {
        network.lock()?;
        Ok(Self(network))
    }
}
impl<N: Network> Drop for Locked<'_, N> {
    fn drop(&mut self) {
        self.0.unlock();
    }
}

/// Tells the supervisor how far the worker has come.
pub fn progress(stage: &str) {
    #[cfg(not(test))]
    println!("{}", json!({"schema": PROGRESS, "stage": stage}));
    #[cfg(test)]
    let _ = stage;
}
fn answer(store: &Store, request: &Request, journal: &Journal, seen: &Snapshot) -> Value {
    let remaining = journal.remaining(seen);
    let state = match (&journal.pending, remaining) {
        (Some(_), _) => "pending",
        (None, 0) => "off",
        (None, _) if journal.holds(seen) => "active",
        _ => "drift",
    };
    let mut value = json!({
        "schema": PROTOCOL, "action": request.action(), "requestId": request.id,
        "ok": true, "code": "ok", "stage": "complete", "verified": true, "durableRestore": true,
        "writerStopped": true, "uid": store.uid, "generation": journal.generation, "state": state,
        "remainingOwnedGroups": remaining, "journalSchema": JOURNAL,
        "workerTimeoutSeconds": BUDGET.as_secs(), "rollback": "not_started",
        "uncertainGenerations": journal.tombstones.len(),
    });
    if let Some(mode) = journal.mode {
        value["mode"] = json!(mode);
    }
    if let Some(port) = journal.port {
        value["port"] = json!(port);
    }
    if journal.somebody_elses(seen) {
        value["blocker"] = json!("unmanaged_loopback_proxy");
    }
    value
}
/// One look or one change. `veto` says that nobody wants the change any more.
pub fn work<N: Network>(
    store: &Store,
    request: &Request,
    back: bool,
    network: &mut N,
    veto: &dyn Fn() -> bool,
) -> Result<Value> {
    progress("journal-read");
    let mut journal = store.load()?;
    progress("sc-read");
    let seen = network.read()?;
    match request.task {
        Task::Look => return Ok(answer(store, request, &journal, &seen)),
        Task::On(..) if !back => require(!veto(), "manual_stop", "preflight")?,
        Task::Off if journal.remaining(&seen) == 0 => {
            if let Some(pending) = &journal.pending {
                store.keep_intent(&pending.request_id)?;
                journal = store.load()?;
                journal.pending = None;
                journal.state = State::Off;
                store.save(&journal)?;
            }
            let mut value = answer(store, request, &journal, &seen);
            value["writeSkipped"] = json!(true);
            value["changedGroups"] = json!(0);
            return Ok(value);
        }
        _ => {}
    }
    progress("sc-lock");
    let locked = Locked::new(network)?;
    let seen = locked.0.read()?;
    if back {
        return give_back(store, request, journal, locked, &seen, veto);
    }
    let (plan, action) = match request.task {
        Task::On(mode, port) => {
            require(journal.pending.is_none(), "rollback_pending", "preflight")?;
            let free = !journal.somebody_elses(&seen);
            require(free, "unmanaged_loopback_proxy", "preflight")?;
            let plan = turn_on(&seen, &journal, mode, port);
            require(!plan.after.is_empty(), "no_active_network", "preflight")?;
            (plan, Action::On)
        }
        _ => (turn_off(&seen, &journal), Action::Off),
    };
    let on = action == Action::On;
    journal.pending = Some(Pending {
        action,
        request_id: request.id.clone(),
        before: plan.before.clone(),
        after: plan.after.clone(),
        proposed_records: plan.records.clone(),
        previous_mode: journal.mode,
        previous_port: journal.port,
    });
    journal.state = State::Pending;
    journal.generation += 1;
    journal.last_request_id = Some(request.id.clone());
    progress("journal-before-commit");
    store.save(&journal)?;
    locked.0.write(&plan, &|| on && veto())?;
    progress("sc-readback");
    let after = locked.0.verify()?;
    require(!(on && veto()), "manual_stop", "after-readback")?;
    let done = matches(&after, &plan.after);
    require(done, "readback_failed", "sc-readback")?;
    journal.pending = None;
    journal.records = plan.records.clone();
    if let Task::On(mode, port) = request.task {
        journal.state = State::Active;
        (journal.mode, journal.port) = (Some(mode), Some(port));
        // On the disk the change stays unfinished until the supervisor has seen
        // that somebody still wants it: until then it can be taken back.
    } else {
        journal.state = State::Off;
        store.save(&journal)?;
    }
    let mut value = answer(store, request, &journal, &after);
    let right = if on {
        value["state"] == "active"
    } else {
        value["remainingOwnedGroups"] == 0
    };
    require(right, "readback_failed", "sc-readback")?;
    value["changedGroups"] = json!(plan.changed());
    value["writeSkipped"] = json!(plan.changed() == 0);
    Ok(value)
}
fn give_back<N: Network>(
    store: &Store,
    request: &Request,
    mut journal: Journal,
    locked: Locked<N>,
    seen: &Snapshot,
    veto: &dyn Fn() -> bool,
) -> Result<Value> {
    let pending = journal
        .pending
        .take()
        .filter(|pending| pending.action == Action::On && pending.request_id == request.id)
        .ok_or_else(|| failure("rollback_pending", "rollback-journal"))?;
    locked.0.write(&take_back(seen, &pending), veto)?;
    progress("rollback-readback");
    let after = locked.0.verify()?;
    let done = matches(&after, &pending.before);
    require(done, "rollback_pending", "rollback-readback")?;
    journal.state = if journal.remaining(&after) == 0 {
        State::Off
    } else {
        State::Active
    };
    store.save(&journal)?;
    let mut value = answer(store, request, &journal, &after);
    value["rollback"] = json!("restored");
    Ok(value)
}
/// Somebody still wants the change, so it is finished.
fn acknowledge(store: &Store, request: &Request) -> Result<()> {
    require(!store.stopped(), "manual_stop", "commit-ack")?;
    let mut journal = store.load()?;
    let pending = journal
        .pending
        .take()
        .filter(|pending| pending.request_id == request.id)
        .ok_or_else(|| failure("invalid_journal", "commit-ack"))?;
    journal.records = pending.proposed_records;
    if let Task::On(mode, port) = request.task {
        (journal.mode, journal.port) = (Some(mode), Some(port));
    }
    journal.state = State::Active;
    store.save(&journal)
}

pub fn refusal(request: &Request, uid: u32, error: &Failure, rollback: &str) -> Value {
    let mut value = json!({
        "schema": PROTOCOL, "action": request.action(), "requestId": request.id, "ok": false,
        "code": error.code, "stage": error.stage, "uid": uid, "verified": false,
        "durableRestore": false, "rollback": rollback, "writerStopped": true,
    });
    if let Some(native) = error.native {
        value["nativeCode"] = json!(native);
    }
    value
}

#[derive(Debug, Default)]
pub struct Child {
    value: Option<Value>,
    late: bool,
    unwanted: bool,
    alive: bool,
    stage: String,
}
fn wait(child: &mut std::process::Child, until: Instant) -> bool {
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return true,
            _ if Instant::now() >= until => return false,
            _ => sleep(Duration::from_millis(10)),
        }
    }
}
/// Runs a worker for at most `budget`, or until `unwanted` says so, and never
/// leaves one behind. A worker says little, so its answer waits in the pipe.
pub fn supervise_child(
    program: &Path,
    words: &[&str],
    input: &[u8],
    budget: Duration,
    unwanted: &dyn Fn() -> bool,
) -> Result<Child> {
    let started = Instant::now();
    let mut child = Command::new(program)
        .args(words)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(system("worker_failed", "worker-start"))?;
    // The pipe has room for a request, so this cannot wait for the worker. One
    // that has ended without reading it tells by its own end how it went.
    let given = child.stdin.take().is_some_and(|mut pipe| {
        let written = pipe.write_all(input);
        written.map_or_else(
            |error| error.kind() == std::io::ErrorKind::BrokenPipe,
            |()| true,
        )
    });
    let reserve = Duration::from_millis(750).min(budget / 2);
    let mut result = Child {
        stage: "worker-start".into(),
        ..Child::default()
    };
    let ended = given
        && loop {
            if wait(&mut child, Instant::now()) {
                break true;
            }
            result.unwanted = unwanted();
            result.late = started.elapsed() >= budget - reserve;
            if result.unwanted || result.late {
                break false;
            }
            sleep(Duration::from_millis(10));
        };
    if !ended {
        unsafe { libc::kill(child.id() as i32, libc::SIGTERM) };
        if !wait(&mut child, Instant::now() + reserve / 3) {
            let _ = child.kill();
        }
        result.alive = !wait(&mut child, Instant::now() + reserve);
    }
    let good = ended && child.try_wait().ok().flatten().is_some();
    if !result.alive {
        let mut text = Vec::new();
        if let Some(pipe) = child.stdout.take() {
            let _ = pipe.take(LARGEST_JOURNAL).read_to_end(&mut text);
        }
        for line in String::from_utf8_lossy(&text).lines() {
            match serde_json::from_str::<Value>(line) {
                Ok(value) if value["schema"] == PROGRESS => {
                    let stage = value["stage"].as_str().unwrap_or_default();
                    stage.clone_into(&mut result.stage);
                }
                Ok(value) if value["schema"] == PROTOCOL && good => result.value = Some(value),
                _ => {}
            }
        }
    }
    let passed = child
        .try_wait()
        .ok()
        .flatten()
        .is_some_and(|status| status.success());
    // A worker that fell after saying "ok" has not finished.
    if !passed
        && result
            .value
            .as_ref()
            .is_some_and(|value| value["ok"] == true)
    {
        result.value = None;
    }
    Ok(result)
}

static CANCELLED: AtomicI32 = AtomicI32::new(0);
extern "C" fn cancel(signal: i32) {
    CANCELLED.store(signal, Ordering::Relaxed);
}
/// The caller may take its request back with a signal.
pub fn listen_to_signals() {
    for signal in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
        unsafe { libc::signal(signal, cancel as *const () as libc::sighandler_t) };
    }
}
fn parent() -> i32 {
    unsafe { libc::getppid() }
}

/// The whole of one request: a bounded worker, and another one that takes the
/// change back when the first has not come to a good end.
pub fn supervise(store: &Store, request: &Request, program: &Path) -> Result<Value> {
    let caller = parent();
    let _lock = store.lock()?;
    let on = matches!(request.task, Task::On(..));
    require(!(on && store.stopped()), "manual_stop", "preflight")?;
    let gone = || parent() != caller || CANCELLED.load(Ordering::Relaxed) != 0;
    let unwanted = || on && (store.stopped() || gone());
    let uid = store.uid.to_string();
    let run = |request: &Request, more: &[&str], unwanted: &dyn Fn() -> bool| {
        let words = [
            &["proxy-worker", request.action(), "--owner-uid", &uid],
            more,
        ]
        .concat();
        let input = request.json().to_string();
        supervise_child(program, &words, input.as_bytes(), BUDGET, unwanted)
    };
    let first = run(request, &[], &unwanted)?;
    if let Some(value) = first.value.as_ref().filter(|value| value["ok"] == true) {
        if !unwanted() {
            if on {
                acknowledge(store, request)?;
                if store.stopped() {
                    let error = failure("manual_stop", "commit-ack");
                    return Ok(refusal(request, store.uid, &error, "pending"));
                }
            }
            return Ok(value.clone());
        }
    }
    let error = why(&first, store.stopped());
    if first.alive {
        let mut value = refusal(request, store.uid, &error, "pending");
        value["writerStopped"] = json!(false);
        return Ok(value);
    }
    if !on {
        let rollback = if request.task == Task::Off {
            "pending"
        } else {
            "not_started"
        };
        return Ok(refusal(request, store.uid, &error, rollback));
    }
    let journal = store.load()?;
    let ours = |pending: &Pending| pending.request_id == request.id;
    if !journal.pending.as_ref().is_some_and(ours) && !store.stopped() {
        return Ok(refusal(request, store.uid, &error, "not_started"));
    }
    store.keep_intent(&request.id)?;
    // A stop means completely off, the connection before this one included.
    let second = if store.stopped() {
        let off = Request {
            task: Task::Off,
            ..request.clone()
        };
        run(&off, &[], &|| false)?
    } else {
        run(request, &["--rollback"], &|| store.stopped())?
    };
    let seen = second.value.unwrap_or(Value::Null);
    let verified = seen["verified"] == true;
    let restored = seen["ok"] == true && verified;
    let rollback = if restored { "restored" } else { "pending" };
    let mut value = refusal(request, store.uid, &error, rollback);
    value["verified"] = json!(verified);
    value["generation"] = seen
        .get("generation")
        .cloned()
        .unwrap_or_else(|| json!(journal.generation));
    value["remainingOwnedGroups"] = seen["remainingOwnedGroups"].clone();
    value["state"] = seen
        .get("state")
        .cloned()
        .unwrap_or_else(|| json!("pending"));
    value["writerStopped"] = json!(!second.alive);
    Ok(value)
}
fn why(child: &Child, stopped: bool) -> Failure {
    if let Some(value) = &child.value {
        let text = |key: &str, other: &str| value[key].as_str().unwrap_or(other).to_owned();
        return Failure {
            code: text("code", "worker_failed"),
            stage: text("stage", &child.stage),
            native: value["nativeCode"].as_i64(),
        };
    }
    let code = match (child.unwanted, child.late) {
        (true, _) if stopped => "manual_stop",
        (true, _) => "request_cancelled",
        (_, true) => "system_settings_timeout",
        _ => "worker_failed",
    };
    failure(code, &child.stage)
}

/// The worker itself. The system ends it when macOS keeps it waiting, also when
/// its supervisor is gone.
pub fn worker<N: Network>(
    store: &Store,
    request: &Request,
    back: bool,
    open: impl FnOnce() -> Result<N>,
) -> Result<Value> {
    let supervisor = parent();
    unsafe {
        for signal in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP, libc::SIGALRM] {
            libc::signal(signal, libc::SIG_DFL);
        }
        libc::alarm(BUDGET.as_secs() as u32);
    }
    progress("sc-open");
    let veto = || store.stopped() || parent() != supervisor || supervisor <= 1;
    work(store, request, back, &mut open()?, &veto)
}
/// At most one short line of input, and no waiting for one that never comes.
pub fn input(required: bool, patience: Duration) -> Result<Vec<u8>> {
    let stdin = std::io::stdin();
    let mut bytes = Vec::new();
    if !required && unsafe { libc::isatty(stdin.as_raw_fd()) } != 0 {
        return Ok(bytes);
    }
    let until = Instant::now() + patience;
    let mut part = [0; 4096];
    while Instant::now() < until {
        let mut wait = libc::pollfd {
            fd: stdin.as_raw_fd(),
            events: libc::POLLIN | libc::POLLHUP,
            revents: 0,
        };
        if unsafe { libc::poll(&mut wait, 1, 20) } <= 0 {
            continue;
        }
        let count = unsafe { libc::read(stdin.as_raw_fd(), part.as_mut_ptr().cast(), part.len()) };
        match count {
            0 => return Ok(bytes),
            count if count > 0 => bytes.extend(&part[..count as usize]),
            _ => return Err(failure("invalid_request", "stdin")),
        }
        let short = bytes.len() as u64 <= LONGEST_REQUEST;
        require(short, "invalid_request", "stdin")?;
    }
    if bytes.is_empty() && !required {
        return Ok(bytes);
    }
    Err(failure("invalid_request", "stdin_timeout"))
}

#[cfg(test)]
#[path = "mac_proxy_tests.rs"]
mod tests;

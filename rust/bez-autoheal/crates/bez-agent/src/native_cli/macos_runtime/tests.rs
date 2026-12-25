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
        let mut before = job(mode);
        // As 1.4 has started it.
        before.document["Label"] = json!("com.bezrabotnyi.bez");
        before.bytes = serde_json::to_vec(&before.document).unwrap();
        let mut saved = snapshot(&before);
        let mut control = Fake::new(before.clone());
        assert!(apply(&mut control, &mut saved, &new, &root, &store).unwrap());
        let after = control.job.as_ref().unwrap();
        assert_eq!(after.document["Label"], LABEL);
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
    let commands = PathBuf::from("/Users/test/.local/bin");
    for argv0 in [
        "bez".to_owned(),
        "bezvpn".to_owned(),
        commands.join("bez").to_str().unwrap().to_owned(),
        commands.join("bezvpn").to_str().unwrap().to_owned(),
        store.join("current/bez").to_str().unwrap().to_owned(),
        store.join("current/bezvpn").to_str().unwrap().to_owned(),
        executable.to_str().unwrap().to_owned(),
    ] {
        assert!(updater_command(
            &format!("{argv0} upgrade"),
            &executable,
            &store,
            &commands
        ));
        assert!(updater_command(
            &format!("{argv0} auto-update run"),
            &executable,
            &store,
            &commands
        ));
    }
    for command in [
        "bez serve",
        "bez --foreign upgrade",
        "/tmp/bez upgrade",
        "bez upgrade extra",
    ] {
        assert!(!updater_command(command, &executable, &store, &commands));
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
    let value = format!(
        "state = running\nprogram = {}\narguments = {{\n{}\nproxy\nengine\nconfig\n}}\npid = 42\n",
        old.display(),
        old.display()
    );
    let parsed = parse_process(&value).unwrap().unwrap();
    assert_eq!(parsed.pid, 42);
    assert_eq!(parsed.arguments.len(), 4);
    assert!(parse_process(&value.replace("pid = 42", "pid = 0")).is_err());
    assert!(parse_process(&format!("{value}program = foreign\n")).is_err());
    assert_eq!(parse_process("state = not running\n").unwrap(), None);
    let nested = format!("service = {{\n{value}resource coalition = {{\nstate = active\n}}\n}}\n");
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
    assert!(!service_present(&output(113, "", &missing), LABEL).unwrap());
    for result in [
        output(1, "", "not authorized"),
        output(113, "", "wrong service"),
        output(127, "", "launchctl missing"),
    ] {
        assert!(service_present(&result, LABEL).is_err());
    }
}

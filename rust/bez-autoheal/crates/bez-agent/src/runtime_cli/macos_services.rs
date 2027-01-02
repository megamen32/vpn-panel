//! Checked GUI adoption/rollback. launchd has no atomic generation CAS: direct
//! native writers share RuntimeLock, and every effect also rechecks its owner.
use super::macos::{plist, run_launch, service_plist};
mod old_names;
use super::*;
use bez_platform::policy::release::is_program;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

#[derive(Clone, Debug, PartialEq, Eq)]
struct PlistFile {
    bytes: Vec<u8>,
    device: u64,
    inode: u64,
    owner: u32,
    group: u32,
    mode: u32,
    modified: (i64, i64),
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct Snapshot {
    file: Option<PlistFile>,
    loaded: bool,
    disabled: bool,
    process: Option<Value>,
}
#[derive(Clone)]
pub(super) struct Backup {
    pub(super) label: &'static str,
    pub(super) bytes: Option<Vec<u8>>,
    pub(super) loaded: bool,
    before: Snapshot,
    owned: Snapshot,
    touched: bool,
}
impl Backup {
    fn new(label: &'static str, before: Snapshot) -> Self {
        Self {
            label,
            bytes: before.file.as_ref().map(|file| file.bytes.clone()),
            loaded: before.loaded,
            owned: before.clone(),
            before,
            touched: false,
        }
    }
}
#[derive(Clone, Debug)]
enum Effect {
    Stop,
    Write(Option<Vec<u8>>),
    Enable(bool),
    Start,
}
trait Control {
    fn observe(&mut self, label: &'static str) -> Result<Snapshot>;
    fn check_stop(&mut self) -> Result<()>;
    fn wait_web_port(&mut self) -> Result<()>;
    fn effect(
        &mut self,
        label: &'static str,
        before: &Snapshot,
        effect: &Effect,
    ) -> Result<Snapshot>;
}
fn same_owner(current: &Snapshot, expected: &Snapshot) -> Result<()> {
    if current != expected {
        return Err("native GUI ownership changed; preserved the later service".into());
    }
    Ok(())
}
fn valid_effect(before: &Snapshot, after: &Snapshot, effect: &Effect) -> bool {
    match effect {
        Effect::Stop => {
            after.file == before.file
                && after.disabled == before.disabled
                && !after.loaded
                && after.process.is_none()
        }
        Effect::Write(bytes) => {
            after.loaded == before.loaded
                && after.disabled == before.disabled
                && after.process == before.process
                && after.file.as_ref().map(|file| &file.bytes) == bytes.as_ref()
        }
        Effect::Enable(enabled) => {
            after.file == before.file
                && after.loaded == before.loaded
                && after.process == before.process
                && after.disabled != *enabled
        }
        Effect::Start => {
            after.file == before.file && after.disabled == before.disabled && after.loaded
        }
    }
}
fn step(
    control: &mut impl Control,
    backup: &mut Backup,
    effect: Effect,
    forward: bool,
) -> Result<()> {
    if matches!(effect, Effect::Start) && old_names::name_now(backup.label) == WEB_LABEL {
        control.wait_web_port()?;
    }
    same_owner(&control.observe(backup.label)?, &backup.owned)?;
    if forward {
        control.check_stop()?;
    }
    backup.touched = true;
    // Only an acknowledged, checked effect becomes the next rollback owner.
    // An ambiguous failed syscall cannot authorize adopting a later service.
    let after = control.effect(backup.label, &backup.owned, &effect)?;
    if !valid_effect(&backup.owned, &after, &effect) {
        return Err("native GUI effect readback differs; ownership was not adopted".into());
    }
    backup.owned = after;
    Ok(())
}
fn wait_running(control: &mut impl Control, backup: &mut Backup, timeout: Duration) -> Result<()> {
    let deadline = Instant::now() + timeout;
    while backup.owned.process.is_none() {
        let current = control.observe(backup.label)?;
        // A successful bootstrap can be acknowledged before its first PID is
        // published. Keep that loaded reservation even if readiness times out.
        let mut expected = backup.owned.clone();
        expected.process = current.process.clone();
        same_owner(&current, &expected)?;
        backup.owned = current;
        if backup.owned.process.is_some() {
            break;
        }
        if Instant::now() >= deadline {
            return Err("native GUI process did not become observable".into());
        }
        std::thread::sleep(
            Duration::from_millis(50).min(deadline.saturating_duration_since(Instant::now())),
        );
    }
    Ok(())
}
fn reload_with(
    control: &mut impl Control,
    backup: &mut Backup,
    bytes: Vec<u8>,
    timeout: Duration,
) -> Result<()> {
    same_owner(&control.observe(backup.label)?, &backup.owned)?;
    if backup.owned.loaded {
        step(control, backup, Effect::Stop, true)?;
    }
    if backup.owned.file.as_ref().map(|file| &file.bytes) != Some(&bytes) {
        step(control, backup, Effect::Write(Some(bytes)), true)?;
    }
    if backup.owned.disabled {
        step(control, backup, Effect::Enable(true), true)?;
    }
    step(control, backup, Effect::Start, true)?;
    wait_running(control, backup, timeout)
}
fn restore_one(control: &mut impl Control, old: &Backup) -> Result<()> {
    if !old.touched {
        return Ok(());
    }
    let current = control.observe(old.label)?;
    same_owner(&current, &old.owned)?;
    if current == old.before {
        return Ok(());
    }
    let mut restoring = old.clone();
    if restoring.owned.loaded {
        step(control, &mut restoring, Effect::Stop, false)?;
    }
    if restoring.owned.file.as_ref().map(|file| &file.bytes) != old.bytes.as_ref() {
        step(
            control,
            &mut restoring,
            Effect::Write(old.bytes.clone()),
            false,
        )?;
    }
    if old.before.loaded {
        // launchd refuses bootstrap for a disabled job, even when that job was
        // loaded before this transaction. Restore the disabled flag afterwards.
        if restoring.owned.disabled {
            step(control, &mut restoring, Effect::Enable(true), false)?;
        }
        step(control, &mut restoring, Effect::Start, false)?;
        if old.before.process.is_some() {
            wait_running(control, &mut restoring, Duration::from_secs(5))?;
        }
    }
    if restoring.owned.disabled != old.before.disabled {
        step(
            control,
            &mut restoring,
            Effect::Enable(!old.before.disabled),
            false,
        )?;
    }
    Ok(())
}
fn restore_with(control: &mut impl Control, backups: &[Backup]) -> Result<()> {
    let mut errors = Vec::new();
    for old in backups {
        if let Err(error) = restore_one(control, old) {
            errors.push(format!("{}: {error}", old.label));
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; ").into())
    }
}

fn read_plist(path: &Path, owner: u32) -> Result<Option<PlistFile>> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(target_os = "macos")]
    options.custom_flags(0x100 | 0x4); // O_NOFOLLOW | O_NONBLOCK
    #[cfg(not(target_os = "macos"))]
    options.custom_flags(0x20000 | 0x800);
    let mut file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let before = file.metadata()?;
    if !before.is_file()
        || before.len() > 64 * 1024
        || before.uid() != owner
        || before.mode() & 0o022 != 0
        || before.nlink() != 1
    {
        return Err("native GUI plist is not an owned bounded regular file".into());
    }
    let mut bytes = Vec::new();
    std::io::Read::by_ref(&mut file)
        .take(64 * 1024 + 1)
        .read_to_end(&mut bytes)?;
    let after = file.metadata()?;
    if bytes.len() as u64 != before.len()
        || before.len() != after.len()
        || (
            before.mtime(),
            before.mtime_nsec(),
            before.ctime(),
            before.ctime_nsec(),
        ) != (
            after.mtime(),
            after.mtime_nsec(),
            after.ctime(),
            after.ctime_nsec(),
        )
    {
        return Err("native GUI plist changed during observation".into());
    }
    Ok(Some(PlistFile {
        bytes,
        device: before.dev(),
        inode: before.ino(),
        owner: before.uid(),
        group: before.gid(),
        mode: before.mode() & 0o7777,
        modified: (before.mtime(), before.mtime_nsec()),
    }))
}
fn owned_arguments(label: &str, args: &[String], store: &Path) -> bool {
    let label = old_names::name_now(label);
    let (binary, tail): (&str, &[&str]) = if label == WEB_LABEL {
        ("bez", &["serve", "--port", "28110"])
    } else if label == TRAY_LABEL {
        ("bez-tray", &[])
    } else {
        return false;
    };
    if args.len() != tail.len() + 1 || args[1..] != *tail {
        return false;
    }
    let path = Path::new(&args[0]);
    if !is_program(&args[0], binary) {
        return false;
    }
    if path.parent() == Some(store.join("current").as_path()) {
        return true;
    }
    let Some(release) = path.parent() else {
        return false;
    };
    let Some(name) = release.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    let Some((commit, platform)) = name.split_once('-') else {
        return false;
    };
    release.parent() == Some(store.join("releases").as_path())
        && commit.len() == 40
        && commit
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        && matches!(platform, "macos-arm64" | "macos-x64")
}
// bootout removes the job before its old process necessarily releases the
// socket. Match Tokio's Unix bind options, including the listen step, so
// TIME_WAIT is not mistaken for a live owner and no connection is sent.
fn wait_web_port(
    address: std::net::SocketAddr,
    mut retry: impl FnMut() -> bool,
) -> std::io::Result<()> {
    loop {
        let result = (|| {
            let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None)?;
            socket.set_reuse_address(true)?;
            socket.bind(&address.into())?;
            socket.listen(1)
        })();
        match result {
            Err(error) if error.kind() == std::io::ErrorKind::AddrInUse && retry() => {}
            other => return other,
        }
    }
}

fn retry_while_starting<T>(
    mut observe: impl FnMut() -> Result<T>,
    mut retry: impl FnMut() -> bool,
) -> Result<T> {
    loop {
        match observe() {
            Err(error) if error.is::<native_cli::ProcessInTransition>() && retry() => {}
            other => return other,
        }
    }
}

fn retry_before(deadline: Instant) -> bool {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return false;
    }
    std::thread::sleep(remaining.min(Duration::from_millis(50)));
    true
}

struct NativeControl {
    owner: u32,
    store: PathBuf,
}
impl NativeControl {
    fn new() -> Result<Self> {
        Ok(Self {
            owner: uid()?.parse()?,
            store: runtime_root()?,
        })
    }
    fn observe_once(&self, label: &'static str) -> Result<Snapshot> {
        let file = read_plist(&plist(label)?, self.owner)?;
        let target = format!("gui/{}/{label}", self.owner);
        let out = run_launch(&["print", &target], 4)?;
        let loaded = if out.status == 0 {
            true
        } else {
            let missing = format!(
                "Could not find service \"{label}\" in domain for user gui: {}",
                self.owner
            );
            if out.status != 113
                || !out.stdout.trim().is_empty()
                || !out.stderr.lines().any(|line| line.trim() == missing)
            {
                return Err(
                    "native GUI launchd observation failed; absence is not confirmed".into(),
                );
            }
            false
        };
        let process = if loaded {
            native_cli::desktop_service_process(&out.stdout)?
        } else {
            None
        };
        if let Some(file) = &file {
            let text = checked(
                "/usr/bin/plutil",
                &["-convert", "json", "-o", "-", "--", "-"],
                Some(&file.bytes),
                4,
            )?;
            let doc: Value = serde_json::from_str(&text)?;
            let args: Vec<String> = serde_json::from_value(doc["ProgramArguments"].clone())?;
            if doc["Label"] != label
                || !owned_arguments(label, &args, &self.store)
                || doc
                    .get("Program")
                    .is_some_and(|program| program.as_str() != args.first().map(String::as_str))
            {
                return Err("native GUI plist has foreign ownership or arguments".into());
            }
            if let Some(process) = &process {
                if process["program"].as_str() != args.first().map(String::as_str)
                    || process["arguments"] != json!(args)
                {
                    return Err("loaded native GUI differs from its owned plist".into());
                }
            }
        } else if loaded {
            return Err("loaded native GUI has no owned plist".into());
        }
        let domain = format!("gui/{}", self.owner);
        let flags = run_launch(&["print-disabled", &domain], 4)?;
        if flags.status != 0 {
            return Err("native GUI enable-state observation failed".into());
        }
        Ok(Snapshot {
            file,
            loaded,
            disabled: native_cli::desktop_service_disabled(&flags.stdout, label)?,
            process,
        })
    }
}
impl Control for NativeControl {
    fn check_stop(&mut self) -> Result<()> {
        stop_latch()
    }
    fn observe(&mut self, label: &'static str) -> Result<Snapshot> {
        let deadline = Instant::now() + Duration::from_secs(5);
        retry_while_starting(|| self.observe_once(label), || retry_before(deadline))
    }
    fn wait_web_port(&mut self) -> Result<()> {
        let deadline = Instant::now() + Duration::from_secs(5);
        let address = (std::net::Ipv4Addr::LOCALHOST, crate::web::DEFAULT_WEB_PORT).into();
        wait_web_port(address, || retry_before(deadline))
            .map_err(|error| format!("desktop API port {address} is not available: {error}").into())
    }
    fn effect(
        &mut self,
        label: &'static str,
        before: &Snapshot,
        effect: &Effect,
    ) -> Result<Snapshot> {
        same_owner(&self.observe(label)?, before)?;
        let target = format!("gui/{}/{label}", self.owner);
        let result = match effect {
            Effect::Stop => run_launch(&["bootout", &target], 5)?,
            Effect::Enable(value) => {
                run_launch(&[if *value { "enable" } else { "disable" }, &target], 5)?
            }
            Effect::Start => {
                let domain = format!("gui/{}", self.owner);
                let path = plist(label)?;
                run_launch(&["bootstrap", &domain, &path.to_string_lossy()], 8)?
            }
            Effect::Write(bytes) => {
                let path = plist(label)?;
                if let Some(bytes) = bytes {
                    write_private(&path, bytes)?;
                } else {
                    fs::remove_file(path)?;
                }
                return self.observe(label);
            }
        };
        if result.status != 0 {
            return Err(format!("native GUI effect failed ({})", result.status).into());
        }
        self.observe(label)
    }
}
pub(super) fn capture() -> Result<Vec<Backup>> {
    old_names::capture(&mut NativeControl::new()?)
}
pub(super) fn reload(backups: &mut [Backup], label: &'static str) -> Result<()> {
    let mut control = NativeControl::new()?;
    old_names::retire(&mut control, backups, label)?;
    let backup = backups
        .iter_mut()
        .find(|backup| backup.label == label)
        .ok_or("missing native GUI backup")?;
    reload_with(
        &mut control,
        backup,
        service_plist(label)?,
        Duration::from_secs(5),
    )
}
pub(super) fn restore(backups: &[Backup]) -> Result<()> {
    restore_with(&mut NativeControl::new()?, backups)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(0);
    #[derive(Clone)]
    struct Job {
        loaded: bool,
        disabled: bool,
        process: Option<Value>,
    }
    struct Fixture {
        root: PathBuf,
        owner: u32,
        jobs: BTreeMap<&'static str, Job>,
        events: Vec<(&'static str, String)>,
        effects: usize,
        observations: usize,
        web_port_checks: usize,
        generation: u64,
        fail_at: Option<usize>,
        ambiguous_at: Option<usize>,
        interpose_at: Option<usize>,
        start_running: bool,
    }
    impl Fixture {
        fn new() -> Self {
            let root = std::env::temp_dir().join(format!(
                "bez-gui-cas-{}-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&root).unwrap();
            fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
            let owner = fs::metadata(&root).unwrap().uid();
            Self {
                root,
                owner,
                jobs: BTreeMap::new(),
                events: Vec::new(),
                effects: 0,
                observations: 0,
                web_port_checks: 0,
                generation: 1,
                fail_at: None,
                ambiguous_at: None,
                interpose_at: None,
                start_running: true,
            }
        }
        fn path(&self, label: &'static str) -> PathBuf {
            self.root.join(format!("{label}.plist"))
        }
        fn seed(
            &mut self,
            label: &'static str,
            bytes: Option<&[u8]>,
            loaded: bool,
            disabled: bool,
        ) -> Backup {
            if let Some(bytes) = bytes {
                write_private(&self.path(label), bytes).unwrap();
            }
            let process = loaded.then(
                || json!({"pid": 101, "identity": "old-start", "executable":"old/release/bez"}),
            );
            self.jobs.insert(
                label,
                Job {
                    loaded,
                    disabled,
                    process,
                },
            );
            Backup::new(label, self.observe(label).unwrap())
        }
        fn replace_process(&mut self, label: &'static str) {
            self.jobs.get_mut(label).unwrap().process =
                Some(json!({"pid":999,"identity":"later-start","executable":"later/release/bez"}));
        }
        fn reload(&mut self, backup: &mut Backup) -> Result<()> {
            reload_with(self, backup, b"candidate plist".to_vec(), Duration::ZERO)
        }
        fn assert_restored(&mut self, backup: &Backup) {
            let actual = self.observe(backup.label).unwrap();
            assert_eq!(
                actual.file.as_ref().map(|file| &file.bytes),
                backup.bytes.as_ref()
            );
            assert_eq!(actual.loaded, backup.before.loaded);
            assert_eq!(actual.disabled, backup.before.disabled);
            assert_eq!(actual.process.is_some(), backup.before.process.is_some());
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.root).unwrap();
        }
    }
    impl Control for Fixture {
        fn check_stop(&mut self) -> Result<()> {
            Ok(())
        }
        fn observe(&mut self, label: &'static str) -> Result<Snapshot> {
            self.observations += 1;
            let job = &self.jobs[label];
            Ok(Snapshot {
                file: read_plist(&self.path(label), self.owner)?,
                loaded: job.loaded,
                disabled: job.disabled,
                process: job.process.clone(),
            })
        }
        fn wait_web_port(&mut self) -> Result<()> {
            self.web_port_checks += 1;
            Ok(())
        }
        fn effect(
            &mut self,
            label: &'static str,
            before: &Snapshot,
            effect: &Effect,
        ) -> Result<Snapshot> {
            self.effects += 1;
            if self.interpose_at == Some(self.effects) {
                self.replace_process(label);
            }
            // Same pre-effect check as the native launchd adapter, after a
            // possible external writer and before any fixture mutation.
            same_owner(&self.observe(label)?, before)?;
            if self.fail_at == Some(self.effects) {
                return Err("injected pre-effect failure".into());
            }
            self.events.push((label, format!("{effect:?}")));
            match effect {
                Effect::Stop => {
                    let job = self.jobs.get_mut(label).unwrap();
                    job.loaded = false;
                    job.process = None;
                }
                Effect::Write(bytes) => {
                    if let Some(bytes) = bytes {
                        write_private(&self.path(label), bytes)?;
                    } else {
                        fs::remove_file(self.path(label))?;
                    }
                }
                Effect::Enable(enabled) => self.jobs.get_mut(label).unwrap().disabled = !enabled,
                Effect::Start => {
                    self.generation += 1;
                    let job = self.jobs.get_mut(label).unwrap();
                    if job.disabled {
                        return Err("launchd refuses disabled bootstrap".into());
                    }
                    job.loaded = true;
                    job.process = self.start_running.then(|| json!({"pid":100+self.generation,
                        "identity":format!("owned-start-{}",self.generation),"executable":"owned/release/bez"}));
                }
            }
            if self.ambiguous_at == Some(self.effects) {
                return Err("injected lost acknowledgement".into());
            }
            self.observe(label)
        }
    }

    #[test]
    fn web_handoff_waits_for_the_previous_listener_to_release_the_port() {
        let old = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = old.local_addr().unwrap();
        assert_eq!(
            wait_web_port(address, || false).unwrap_err().kind(),
            std::io::ErrorKind::AddrInUse
        );
        let mut old = Some(old);
        wait_web_port(address, || old.take().is_some()).unwrap();
        assert!(
            old.is_none(),
            "must not start while the old listener is open"
        );
    }

    #[test]
    fn gui_observation_retries_transitional_pid_but_not_ambiguous_readback() {
        let starting = "state = spawn scheduled\npid = 42\n";
        let mut prints = [starting, "state = not running\n"].into_iter();
        assert!(retry_while_starting(
            || native_cli::desktop_service_process(prints.next().unwrap()),
            || true
        )
        .unwrap()
        .is_none());
        assert!(prints.next().is_none());

        assert!(retry_while_starting(
            || native_cli::desktop_service_process("state = running\npid = 0\n"),
            || panic!("malformed readback is not a transition")
        )
        .is_err());
    }

    #[test]
    fn acknowledged_gui_generation_restores_its_original_running_service() {
        let mut fixture = Fixture::new();
        let mut backup = fixture.seed(WEB_LABEL, Some(b"old plist"), true, false);
        fixture.reload(&mut backup).unwrap();
        let candidate = fixture.observe(WEB_LABEL).unwrap().process;
        restore_with(&mut fixture, &[backup.clone()]).unwrap();
        fixture.assert_restored(&backup);
        assert_ne!(fixture.observe(WEB_LABEL).unwrap().process, candidate);
    }
    #[test]
    fn later_process_with_identical_plist_is_preserved_without_any_effect() {
        let mut fixture = Fixture::new();
        let mut backup = fixture.seed(WEB_LABEL, Some(b"candidate plist"), true, false);
        fixture.reload(&mut backup).unwrap();
        fixture.replace_process(WEB_LABEL);
        let later = fixture.observe(WEB_LABEL).unwrap();
        fixture.events.clear();
        assert!(restore_with(&mut fixture, &[backup]).is_err());
        assert_eq!(fixture.observe(WEB_LABEL).unwrap(), later);
        assert!(fixture.events.is_empty());
    }
    #[test]
    fn later_plist_bytes_inode_or_disabled_owner_are_preserved() {
        for change in ["bytes", "inode", "disabled"] {
            let mut fixture = Fixture::new();
            let mut backup = fixture.seed(WEB_LABEL, Some(b"old plist"), true, false);
            fixture.reload(&mut backup).unwrap();
            match change {
                "bytes" => write_private(&fixture.path(WEB_LABEL), b"later plist").unwrap(),
                "inode" => write_private(&fixture.path(WEB_LABEL), b"candidate plist").unwrap(),
                _ => fixture.jobs.get_mut(WEB_LABEL).unwrap().disabled = true,
            }
            let later = fixture.observe(WEB_LABEL).unwrap();
            fixture.events.clear();
            assert!(restore_with(&mut fixture, &[backup]).is_err(), "{change}");
            assert_eq!(fixture.observe(WEB_LABEL).unwrap(), later, "{change}");
            assert!(fixture.events.is_empty(), "{change}");
        }
    }
    #[test]
    fn untouched_captured_gui_is_not_observed_or_restarted_on_core_failure() {
        let mut fixture = Fixture::new();
        let backup = fixture.seed(TRAY_LABEL, Some(b"old plist"), true, false);
        fixture.replace_process(TRAY_LABEL);
        fixture.observations = 0;
        restore_with(&mut fixture, &[backup]).unwrap();
        assert_eq!(fixture.observations, 0);
        assert!(fixture.events.is_empty());
    }
    #[test]
    fn conflicting_web_does_not_prevent_independent_owned_tray_rollback() {
        let mut fixture = Fixture::new();
        let mut web = fixture.seed(WEB_LABEL, Some(b"old web"), true, false);
        let mut tray = fixture.seed(TRAY_LABEL, Some(b"old tray"), true, false);
        fixture.reload(&mut web).unwrap();
        fixture.reload(&mut tray).unwrap();
        fixture.replace_process(WEB_LABEL);
        let foreign = fixture.observe(WEB_LABEL).unwrap();
        fixture.events.clear();
        let error = restore_with(&mut fixture, &[web, tray.clone()])
            .unwrap_err()
            .to_string();
        assert!(error.contains(WEB_LABEL));
        assert_eq!(fixture.observe(WEB_LABEL).unwrap(), foreign);
        assert!(fixture.events.iter().all(|(label, _)| *label == TRAY_LABEL));
        fixture.assert_restored(&tray);
    }
    // Protects: after 1.4 there are only services with the new names, and a new
    // version that does not work gives the services of 1.4 back.
    #[test]
    fn services_of_1_4_give_way_to_the_new_names_and_come_back() {
        let old = ["com.bezrabotnyi.bez-web", "com.bezrabotnyi.bez-tray"];
        let mut fixture = Fixture::new();
        fixture.seed(old[0], Some(b"old web"), true, false);
        fixture.seed(old[1], Some(b"old tray"), false, false);
        fixture.seed(WEB_LABEL, None, false, false);
        fixture.seed(TRAY_LABEL, None, false, false);
        let mut backups = old_names::capture(&mut fixture).unwrap();
        assert!(backups[0].loaded && !backups[1].loaded);
        for (at, label) in [WEB_LABEL, TRAY_LABEL].into_iter().enumerate() {
            old_names::retire(&mut fixture, &mut backups, label).unwrap();
            fixture.reload(&mut backups[at]).unwrap();
            assert!(!fixture.path(old[at]).exists() && !fixture.jobs[old[at]].loaded);
            assert!(fixture.jobs[label].loaded);
        }
        let stopped = |name: &str| (name.to_owned(), "Stop".to_owned());
        fixture.events.clear();
        restore_with(&mut fixture, &backups).unwrap();
        assert!(!fixture.path(WEB_LABEL).exists() && !fixture.path(TRAY_LABEL).exists());
        assert_eq!(fs::read(fixture.path(old[0])).unwrap(), b"old web");
        assert_eq!(fs::read(fixture.path(old[1])).unwrap(), b"old tray");
        assert!(fixture.jobs[old[0]].loaded && !fixture.jobs[old[1]].loaded);
        // Both directions gate web bootstrap on port availability; neither
        // tray bootstrap waits on the desktop API.
        assert_eq!(fixture.web_port_checks, 2);
        // The new page lets the port go before the old one starts.
        let events = fixture
            .events
            .iter()
            .map(|(name, effect)| (name.to_string(), effect.clone()));
        let events = events.collect::<Vec<_>>();
        let at = |event| events.iter().position(|seen| *seen == event).unwrap();
        assert!(at(stopped(WEB_LABEL)) < at((old[0].to_owned(), "Start".to_owned())));
    }
    #[test]
    fn owner_is_rechecked_after_planning_and_immediately_before_effect() {
        let mut fixture = Fixture::new();
        let mut backup = fixture.seed(WEB_LABEL, Some(b"old plist"), true, false);
        fixture.reload(&mut backup).unwrap();
        fixture.events.clear();
        fixture.interpose_at = Some(fixture.effects + 1);
        assert!(restore_with(&mut fixture, &[backup]).is_err());
        assert!(fixture.events.is_empty());
        assert_eq!(
            fixture.jobs[WEB_LABEL].process.as_ref().unwrap()["identity"],
            "later-start"
        );
    }
    #[test]
    fn partial_acknowledged_reload_steps_restore_loaded_disabled_baseline() {
        for failure in 1..=4 {
            let mut fixture = Fixture::new();
            let mut backup = fixture.seed(WEB_LABEL, Some(b"old plist"), true, true);
            fixture.fail_at = Some(failure);
            assert!(fixture.reload(&mut backup).is_err(), "{failure}");
            fixture.fail_at = None;
            restore_with(&mut fixture, &[backup.clone()]).unwrap();
            fixture.assert_restored(&backup);
        }
    }
    #[test]
    fn successful_loaded_disabled_rollback_bootstraps_before_restoring_disable() {
        let mut fixture = Fixture::new();
        let mut backup = fixture.seed(WEB_LABEL, Some(b"old plist"), true, true);
        fixture.reload(&mut backup).unwrap();
        fixture.events.clear();
        restore_with(&mut fixture, &[backup.clone()]).unwrap();
        fixture.assert_restored(&backup);
        assert_eq!(fixture.events.last().unwrap().1, "Enable(false)");
    }
    #[test]
    fn acknowledged_bootstrap_without_pid_remains_owned_when_readiness_times_out() {
        let mut fixture = Fixture::new();
        let mut backup = fixture.seed(WEB_LABEL, Some(b"old plist"), true, false);
        fixture.start_running = false;
        assert!(fixture
            .reload(&mut backup)
            .unwrap_err()
            .to_string()
            .contains("observable"));
        assert!(backup.owned.loaded);
        assert!(backup.owned.process.is_none());
        fixture.start_running = true;
        restore_with(&mut fixture, &[backup.clone()]).unwrap();
        fixture.assert_restored(&backup);
    }
    #[test]
    fn lost_mutation_acknowledgement_does_not_claim_unverified_later_state() {
        let mut fixture = Fixture::new();
        let mut backup = fixture.seed(WEB_LABEL, Some(b"old plist"), true, false);
        fixture.ambiguous_at = Some(2); // plist changed, successful write was not acknowledged
        assert!(fixture.reload(&mut backup).is_err());
        fixture.events.clear();
        assert!(restore_with(&mut fixture, &[backup]).is_err());
        assert!(fixture.events.is_empty());
        assert_eq!(
            fs::read(fixture.path(WEB_LABEL)).unwrap(),
            b"candidate plist"
        );
    }
    #[test]
    fn formerly_absent_service_is_removed_only_when_our_generation_is_still_owned() {
        let mut fixture = Fixture::new();
        let mut backup = fixture.seed(TRAY_LABEL, None, false, false);
        fixture.reload(&mut backup).unwrap();
        restore_with(&mut fixture, &[backup.clone()]).unwrap();
        fixture.assert_restored(&backup);
        assert!(!fixture.path(TRAY_LABEL).exists());
    }
    #[test]
    fn plist_descriptor_rejects_symlink_and_nonregular_paths() {
        let fixture = Fixture::new();
        let real = fixture.root.join("real");
        write_private(&real, b"plist").unwrap();
        let link = fixture.root.join("link");
        symlink(&real, &link).unwrap();
        assert!(read_plist(&link, fixture.owner).is_err());
        assert!(read_plist(&fixture.root, fixture.owner).is_err());
    }
    #[test]
    fn exact_gui_argument_and_disabled_contract_rejects_foreign_or_ambiguous_values() {
        let root = Path::new("/fixture/runtime");
        let args = vec![
            "/fixture/runtime/current/bez".into(),
            "serve".into(),
            "--port".into(),
            "28110".into(),
        ];
        assert!(owned_arguments(WEB_LABEL, &args, root));
        let mut wrong = args.clone();
        wrong[0] = "/foreign/bez".into();
        assert!(!owned_arguments(WEB_LABEL, &wrong, root));
        assert!(!owned_arguments(TRAY_LABEL, &args, root));
        assert!(native_cli::desktop_service_disabled(
            &format!("\"{WEB_LABEL}\" => true\n"),
            WEB_LABEL
        )
        .unwrap());
        assert!(native_cli::desktop_service_disabled(
            &format!("\"{WEB_LABEL}\" => true\n\"{WEB_LABEL}\" => false\n"),
            WEB_LABEL
        )
        .is_err());
    }
}

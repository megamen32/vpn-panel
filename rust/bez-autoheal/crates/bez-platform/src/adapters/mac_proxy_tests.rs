// Protects: a proxy is on only when every connected network really has it; a
// change that failed, was stopped or came late is taken back, up to what was
// there before BezVPN; and nobody else's settings or files are touched.
use super::*;
use bez_core::policy::mac_proxy::{desired, merged, Fields, Service};
use std::cell::Cell;
use std::rc::Rc;

type Hook = Box<dyn Fn(&mut Snapshot)>;
#[derive(Default)]
struct Fake {
    now: Snapshot,
    denied: bool,
    blind: bool,
    before: Option<Hook>,
    after: Option<Hook>,
    fails_before: bool,
    fails_after: bool,
    unverified: bool,
    writes: usize,
    locks: usize,
}
impl Network for Fake {
    fn read(&mut self) -> Result<Snapshot> {
        require(!self.blind, "system_settings_error", "sc-read")?;
        Ok(self.now.clone())
    }
    fn lock(&mut self) -> Result<()> {
        self.locks += 1;
        require(!self.denied, "permission_denied", "sc-lock")
    }
    fn unlock(&mut self) {}
    fn write(&mut self, plan: &Plan, veto: &dyn Fn() -> bool) -> Result<()> {
        require(
            matches(&self.now, &plan.before),
            "concurrent_change",
            "sc-cas",
        )?;
        if let Some(hook) = &self.before {
            hook(&mut self.now);
        }
        require(!veto(), "manual_stop", "before-commit")?;
        require(!self.fails_before, "system_settings_timeout", "sc-commit")?;
        if plan.changed() > 0 {
            for (id, after) in &plan.after {
                let row = self.now.get_mut(id).unwrap();
                row.proxy = merged(&row.proxy, after);
            }
            self.writes += 1;
        }
        if let Some(hook) = &self.after {
            hook(&mut self.now);
        }
        require(!veto(), "manual_stop", "after-commit")?;
        require(!self.fails_after, "system_settings_timeout", "sc-apply")
    }
    fn verify(&mut self) -> Result<Snapshot> {
        require(!self.unverified, "readback_failed", "sc-readback")?;
        Ok(self.now.clone())
    }
}
struct Mac {
    folder: PathBuf,
    store: Store,
    network: Fake,
}
impl Drop for Mac {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.folder);
    }
}
fn fields(value: Value) -> Fields {
    value.as_object().unwrap().clone()
}
fn before() -> Fields {
    fields(
        json!({"HTTPEnable": 0, "HTTPSEnable": 0, "SOCKSEnable": 0, "ProxyAutoConfigEnable": 1,
        "ProxyAutoDiscoveryEnable": 1, "ProxyAutoConfigURLString": "https://foreign.invalid/pac",
        "ExceptionList": ["*.local"]}),
    )
}
fn row(proxy: Fields, eligible: bool) -> Service {
    Service { proxy, eligible }
}
fn mac() -> Mac {
    let folder = std::env::temp_dir().join(format!("bez-mac-proxy-{}", identifier()));
    prepare(&folder.join("state"), 501).unwrap();
    let store = Store {
        uid: 501,
        root: folder.join("state"),
        owner: unsafe { libc::getuid() },
        above: vec![folder.clone()],
        stop: folder.join("STOP.json"),
        codec: Codec {
            write: |value| serde_json::to_vec(value).map_err(|error| error.to_string()),
            read: |bytes| serde_json::from_slice(bytes).map_err(|error| error.to_string()),
        },
    };
    let now = Snapshot::from([("service".to_owned(), row(before(), true))]);
    Mac {
        folder,
        store,
        network: Fake {
            now,
            ..Fake::default()
        },
    }
}
fn on(mode: Mode) -> Request {
    let port = if mode == Mode::Http { 28109 } else { 28108 };
    Request {
        id: identifier(),
        task: Task::On(mode, port),
    }
}
fn request(task: Task) -> Request {
    Request {
        id: identifier(),
        task,
    }
}
impl Mac {
    fn work(&mut self, request: &Request, back: bool) -> Result<Value> {
        let store = self.store.clone();
        work(&store, request, back, &mut self.network, &|| {
            store.stopped()
        })
    }
    fn turn_on(&mut self, request: &Request) {
        let answer = self.work(request, false).unwrap();
        assert_eq!(
            (&answer["ok"], &answer["state"]),
            (&json!(true), &json!("active"))
        );
        assert!(
            self.store.load().unwrap().pending.is_some(),
            "not confirmed yet"
        );
        acknowledge(&self.store, request).unwrap();
    }
    fn fails(&mut self, request: &Request, back: bool, code: &str) {
        let error = self.work(request, back).unwrap_err();
        assert_eq!(error.code, code, "{error:?}");
    }
    fn off(&mut self) -> Value {
        let answer = self.work(&request(Task::Off), false).unwrap();
        assert_eq!(
            (&answer["state"], &answer["remainingOwnedGroups"]),
            (&json!("off"), &json!(0))
        );
        answer
    }
    fn proxy(&mut self) -> &mut Fields {
        &mut self.network.now.get_mut("service").unwrap().proxy
    }
}

#[test]
fn only_a_mode_and_a_port_can_be_asked_for() {
    let good = on(Mode::Http).json();
    let read = |value: &Value| Request::read("proxy-on", value.to_string().as_bytes());
    assert_eq!(read(&good).unwrap().task, Task::On(Mode::Http, 28109));
    for (key, value) in [
        ("path", json!("/private")),
        ("uid", json!(0)),
        ("service", json!("x")),
        ("port", json!(true)),
        ("port", json!(80)),
        ("mode", json!("off")),
        ("requestId", json!("1")),
        ("schema", json!("other")),
    ] {
        let mut other = good.clone();
        other[key] = value;
        assert!(read(&other).is_err(), "{key}");
    }
    assert!(Request::read("proxy-off", good.to_string().as_bytes()).is_err());
    assert_eq!(Request::read("proxy-off", b"").unwrap().task, Task::Off);
    assert!(Request::read("proxy-on", b"").is_err());
}

#[test]
fn on_and_off_give_the_first_settings_back() {
    let mut mac = mac();
    let first = mac.network.now.clone();
    mac.turn_on(&on(Mode::Http));
    mac.turn_on(&on(Mode::Socks));
    assert_eq!(mac.proxy()["SOCKSPort"], 28108);
    mac.off();
    assert_eq!(mac.network.now, first);
    let (writes, locks) = (mac.network.writes, mac.network.locks);
    assert_eq!(mac.off()["writeSkipped"], true);
    assert_eq!((mac.network.writes, mac.network.locks), (writes, locks));
}

#[test]
fn a_refusal_changes_nothing() {
    let mut denied = mac();
    denied.network.denied = true;
    denied.fails(&on(Mode::Http), false, "permission_denied");
    assert!(!denied.store.exists().unwrap() && denied.network.writes == 0);

    let mut taken = mac();
    *taken.proxy() = desired(&before(), Mode::Http, 28109);
    let answer = taken.work(&request(Task::Look), false).unwrap();
    assert_eq!(answer["blocker"], "unmanaged_loopback_proxy");
    taken.fails(&on(Mode::Http), false, "unmanaged_loopback_proxy");
    assert!(!taken.store.exists().unwrap() && taken.network.writes == 0);

    let mut blind = mac();
    blind.network.blind = true;
    blind.fails(&request(Task::Look), false, "system_settings_error");

    let mut nowhere = mac();
    nowhere.network.now.get_mut("service").unwrap().eligible = false;
    nowhere.fails(&on(Mode::Http), false, "no_active_network");
}

#[test]
fn a_failed_change_goes_back_to_the_one_before_it() {
    let mut mac = mac();
    let first = mac.network.now.clone();
    mac.turn_on(&on(Mode::Http));
    let http = mac.network.now.clone();
    for late in [false, true] {
        let next = on(Mode::Socks);
        (mac.network.fails_before, mac.network.fails_after) = (!late, late);
        mac.fails(&next, false, "system_settings_timeout");
        mac.store.keep_intent(&next.id).unwrap();
        (mac.network.fails_before, mac.network.fails_after) = (false, false);
        assert_eq!(mac.work(&next, true).unwrap()["rollback"], "restored");
        assert_eq!(mac.network.now, http);
        assert!(!mac.store.load().unwrap().tombstones.is_empty());
    }
    // macOS finishes the change after everybody has given it up.
    *mac.proxy() = desired(&before(), Mode::Socks, 28108);
    let seen = mac.work(&request(Task::Look), false).unwrap();
    assert!(seen["remainingOwnedGroups"].as_u64().unwrap() > 0 && seen["state"] != "off");
    // Even a new connection does not take the late change for a starting point.
    mac.turn_on(&on(Mode::Http));
    mac.off();
    assert_eq!(mac.network.now, first);
}

#[test]
fn a_network_that_appears_in_between_is_not_reported_as_covered() {
    let mut mac = mac();
    let first = mac.network.now.clone();
    let request = on(Mode::Http);
    mac.network.after = Some(Box::new(|now| {
        now.insert("new".into(), row(before(), true));
    }));
    mac.fails(&request, false, "readback_failed");
    mac.store.keep_intent(&request.id).unwrap();
    mac.network.after = None;
    assert_eq!(mac.work(&request, true).unwrap()["rollback"], "restored");
    assert_eq!(mac.network.now["service"], first["service"]);
    assert_eq!(mac.network.now["new"].proxy, before());
}

#[test]
fn what_somebody_changed_in_between_survives() {
    let mut mac = mac();
    let request = on(Mode::Http);
    mac.network.after = Some(Box::new(|now| {
        let proxy = &mut now.get_mut("service").unwrap().proxy;
        proxy.insert("HTTPProxy".into(), json!("192.0.2.77"));
    }));
    mac.fails(&request, false, "readback_failed");
    mac.network.after = None;
    mac.fails(&request, true, "rollback_pending");
    assert_eq!(mac.proxy()["HTTPProxy"], "192.0.2.77");
    assert!(mac.store.load().unwrap().pending.is_some());
}

#[test]
fn moving_to_another_network_keeps_both_in_order() {
    for removed in [false, true] {
        let mut mac = mac();
        mac.turn_on(&on(Mode::Http));
        mac.off();
        let mut theirs = before();
        theirs.insert("HTTPProxy".into(), json!("192.0.2.88"));
        if removed {
            mac.network.now.remove("service");
        } else {
            let old = row(theirs.clone(), false);
            mac.network.now.insert("service".into(), old);
        }
        mac.network.now.insert("b".into(), row(before(), true));
        mac.turn_on(&on(Mode::Http));
        mac.off();
        assert_eq!(mac.network.now["b"].proxy, before());
        assert_eq!(mac.network.now.contains_key("service"), !removed);
        if !removed {
            assert_eq!(mac.network.now["service"].proxy, theirs);
        }
    }
}

#[test]
fn a_change_that_never_began_is_closed_by_off_and_remembered() {
    let mut mac = mac();
    mac.network.fails_before = true;
    mac.fails(&on(Mode::Http), false, "system_settings_timeout");
    mac.fails(&on(Mode::Http), false, "rollback_pending");
    mac.network.fails_before = false;
    assert_eq!(mac.off()["writeSkipped"], true);
    let journal = mac.store.load().unwrap();
    assert!(journal.pending.is_none() && !journal.tombstones.is_empty());
    mac.turn_on(&on(Mode::Http));
}

#[test]
fn a_stop_wins_at_every_moment() {
    let stopping = |at_commit: bool| {
        let mut mac = mac();
        let first = mac.network.now.clone();
        let stop = mac.store.stop.clone();
        let hook: Hook = Box::new(move |_| fs::write(&stop, "").unwrap());
        if at_commit {
            mac.network.before = Some(hook);
        } else {
            mac.network.after = Some(hook);
        }
        let request = on(Mode::Http);
        mac.fails(&request, false, "manual_stop");
        assert_eq!(mac.network.writes, usize::from(!at_commit));
        mac.store.keep_intent(&request.id).unwrap();
        (mac.network.before, mac.network.after) = (None, None);
        mac.off();
        assert_eq!(mac.network.now, first);
        mac.fails(&on(Mode::Http), false, "manual_stop");
    };
    stopping(true);
    stopping(false);
    // A link that leads nowhere is a stop too.
    let mac = mac();
    std::os::unix::fs::symlink("/nowhere", &mac.store.stop).unwrap();
    assert!(mac.store.stopped());
}

#[test]
fn a_journal_that_others_can_reach_is_not_read() {
    use std::os::unix::fs::PermissionsExt;
    let mac = mac();
    let store = &mac.store;
    store.save(&store.load().unwrap()).unwrap();
    let mode = |path: &Path, mode| fs::set_permissions(path, fs::Permissions::from_mode(mode));
    let refused = || store.load().unwrap_err().code == "untrusted_journal_path";
    mode(&store.file(), 0o644).unwrap();
    assert!(refused());
    mode(&store.file(), 0o600).unwrap();
    let kept = store.folder().join("kept");
    fs::rename(store.file(), &kept).unwrap();
    std::os::unix::fs::symlink(&kept, store.file()).unwrap();
    assert!(refused());
    fs::remove_file(store.file()).unwrap();
    fs::hard_link(&kept, store.file()).unwrap();
    assert!(refused());
    fs::remove_file(&kept).unwrap();
    assert!(store.load().is_ok());
    fs::write(store.file(), "{}").unwrap();
    assert_eq!(store.load().unwrap_err().code, "invalid_journal");
    mode(&store.folder(), 0o755).unwrap();
    assert!(refused());
    let stranger = Store {
        owner: store.owner + 1,
        ..store.clone()
    };
    mode(&store.folder(), 0o700).unwrap();
    assert!(stranger.load().is_err());
    let _lock = store.lock().unwrap();
    assert_eq!(store.lock().unwrap_err().code, "operation_busy");
}

fn shell(text: &str, budget: u64, unwanted: &dyn Fn() -> bool) -> (Child, Duration) {
    let started = Instant::now();
    let budget = Duration::from_millis(budget);
    let words = ["-c", text];
    let child = supervise_child(Path::new("/bin/sh"), &words, b"{}", budget, unwanted).unwrap();
    (child, started.elapsed())
}
#[test]
fn a_worker_is_bounded_and_believed_only_after_a_good_end() {
    let said = r#"echo '{"schema":"bez.proxy-worker.progress.v1","stage":"sc-commit"}'; echo '{"schema":"bez.proxy-control.v1","ok":true}'"#;
    let (good, _) = shell(said, 5000, &|| false);
    assert_eq!(
        (good.stage.as_str(), good.value.is_some()),
        ("sc-commit", true)
    );
    let (fell, _) = shell(&format!("{said}; exit 1"), 5000, &|| false);
    assert!(fell.value.is_none() && !fell.late);
    // It does not listen to the polite signal.
    let deaf = format!("trap '' TERM; {said}; exec sleep 30");
    let (late, spent) = shell(&deaf, 600, &|| false);
    assert!(late.late && !late.alive && late.value.is_none());
    assert_eq!(late.stage, "sc-commit");
    assert!(spent < Duration::from_secs(3), "{spent:?}");
    let asked = Rc::new(Cell::new(0));
    let (unwanted, _) = shell(&deaf, 5000, &|| {
        asked.set(asked.get() + 1);
        asked.get() > 3
    });
    assert!(unwanted.unwanted && !unwanted.alive && unwanted.value.is_none());
}

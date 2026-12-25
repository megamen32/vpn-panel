//! macOS: launchd, the privileged helper, system proxy, Smart DNS and tunnels.
//! Policy, selection and probing stay in the modules every system shares.
use super::*;
use bez_platform::adapters::macos_xray::NATIVE_XRAY_READY_TIMEOUT;

const HELPER: &str = "/Library/PrivilegedHelperTools/com.bezrabotnyi.bez";
const SUPPORT: &str = "/Library/Application Support/BezVPN";
pub(super) const LABEL: &str = "com.bezrabotnyi.bez";
fn trusted_root_executable(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        for (i, p) in path.ancestors().enumerate() {
            let m = fs::symlink_metadata(p)?;
            if m.file_type().is_symlink()
                || m.uid() != 0
                || m.mode() & 0o022 != 0
                || (i == 0 && (!m.is_file() || m.mode() & 0o111 == 0))
                || (i > 0 && !m.is_dir())
            {
                return Err("untrusted privileged component".into());
            }
        }
    }
    Ok(())
}
fn privileged(action: &str, input: Option<&[u8]>, seconds: u64) -> Result<ProcessResult> {
    let seconds = if matches!(action, "dns-on" | "dns-service-on" | "dns-sync-hosts") {
        seconds.max(125)
    } else if matches!(action, "vpn-on" | "vpn-off") || action.starts_with("hosts-") {
        seconds.max(45)
    } else {
        seconds
    };
    trusted_root_executable(Path::new(HELPER))?;
    let result = run(
        Path::new("/usr/bin/sudo"),
        &["-k", "-n", HELPER, action],
        input,
        seconds,
    )?;
    if result.status == 75 && action.starts_with("hosts-") {
        return Err("confirmation_required:hosts-unverified".into());
    }
    if result.status != 0 {
        return Err(format!(
            "privileged {action} failed: {}",
            result.stderr.chars().take(600).collect::<String>()
        )
        .into());
    }
    Ok(result)
}
fn root_proxy(action: &str, request: Option<&Value>) -> Result<Value> {
    trusted_root_executable(&Path::new(SUPPORT).join("bez-network-control"))?;
    let input = request.map(serde_json::to_vec).transpose()?;
    let output = privileged(action, input.as_deref(), 30)?;
    let v: Value = serde_json::from_str(&output.stdout)?;
    if v["schema"] != "bez.proxy-control.v1"
        || v["action"] != action
        || v["uid"] != uid()
        || v["ok"] != true
        || v["verified"] != true
        || v["writerStopped"] != true
        || request.is_some_and(|r| r["requestId"] != v["requestId"])
    {
        return Err("root proxy identity or verification failed; no success assumed".into());
    }
    Ok(v)
}
pub(super) fn apply_proxy(root: &Path, mode: &str) -> Result<()> {
    check_stop()?;
    let d = DesktopSnapshot::read(root)?;
    let port = if mode == "http" {
        d.http_port
    } else {
        d.socks_port
    };
    let caps = root_proxy("proxy-capabilities", None)?;
    if caps["durableRestore"] != true {
        return Err("durable system proxy recovery is unavailable".into());
    }
    if root.join("proxy-global-transition.plist").exists()
        || (root.join("service-proxies.plist").exists() && caps["remainingOwnedGroups"] == 0)
    {
        return Err("existing proxy ownership requires restoration before activation".into());
    }
    atomic_write(&root.join("proxy-backend"), b"root\n")?;
    let request =
        json!({"schema":"bez.proxy-control.v1","requestId":request_id()?,"mode":mode,"port":port});
    let result = root_proxy("proxy-on", Some(&request));
    let observed = root_proxy("proxy-capabilities", None);
    let good = |v: &Value| {
        v["state"] == "active"
            && v["mode"] == mode
            && v["port"] == port
            && v["remainingOwnedGroups"].as_u64().unwrap_or(0) > 0
    };
    match (result, observed) {
        (Ok(v), Ok(readback)) if good(&v) && good(&readback) => {
            atomic_write(&root.join("proxy-state"), b"# bez-proxy-managed-v3\n")?;
            Ok(())
        }
        _ => {
            let restore = restore_proxy(root);
            Err(if restore.is_ok() {
                "system proxy activation was not verified; previous settings restored"
            } else {
                "system proxy activation was not verified; rollback requires attention"
            }
            .into())
        }
    }
}
pub(super) fn restore_proxy(root: &Path) -> Result<()> {
    cleanup_steps(vec![
        (
            "root system proxy",
            Box::new(|| {
                let caps = root_proxy("proxy-capabilities", None)?;
                if caps["remainingOwnedGroups"].as_u64().unwrap_or(0) > 0
                    || root.join("proxy-backend").exists()
                {
                    let restored = root_proxy(
                        "proxy-off",
                        Some(&json!({"schema":"bez.proxy-control.v1","requestId":request_id()?})),
                    )?;
                    let verify = root_proxy("proxy-capabilities", None)?;
                    if restored["remainingOwnedGroups"] != 0 || verify["remainingOwnedGroups"] != 0
                    {
                        return Err("system proxy restoration not verified".into());
                    }
                    remove_if_exists(&root.join("proxy-backend"))?;
                }
                Ok(())
            }),
        ),
        (
            "legacy proxy transaction",
            Box::new(|| {
                if root.join("proxy-global-transition.plist").exists() {
                    return Err("legacy proxy transaction requires recovery".into());
                }
                Ok(())
            }),
        ),
        (
            "service proxies",
            Box::new(|| {
                if root.join("service-proxies.plist").exists() {
                    checked(&network_tool(root), &["restore-proxies"], None, 15)?;
                    if root.join("service-proxies.plist").exists() {
                        return Err("service proxy restoration not verified".into());
                    }
                }
                Ok(())
            }),
        ),
        (
            "legacy proxy snapshot",
            Box::new(|| {
                if root.join("proxy-state").exists() {
                    let state = text(&root.join("proxy-state"))?;
                    if state
                        .lines()
                        .any(|line| !line.trim().is_empty() && !line.starts_with('#'))
                    {
                        return Err(
                            "legacy proxy snapshot needs migration; preserved for recovery".into(),
                        );
                    }
                    remove_if_exists(&root.join("proxy-state"))?;
                }
                Ok(())
            }),
        ),
    ])
}
pub(super) fn launch_target() -> String {
    format!("gui/{}/{LABEL}", uid())
}
pub(super) fn loaded(_root: &Path) -> Result<bool> {
    Ok(run(
        Path::new("/bin/launchctl"),
        &["print", &launch_target()],
        None,
        4,
    )?
    .status
        == 0)
}
pub(super) fn stop_daemon(root: &Path) -> Result<()> {
    if loaded(root)? {
        let r = run(
            Path::new("/bin/launchctl"),
            &["bootout", &launch_target()],
            None,
            6,
        )?;
        if r.status != 0 && loaded(root)? {
            return Err("Xray launch job could not be stopped".into());
        }
    }
    let stop = Instant::now() + Duration::from_secs(5);
    while loaded(root)? {
        if Instant::now() >= stop {
            return Err("Xray launch job did not stop".into());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Ok(())
}
fn ensure_guard_supervisor(root: &Path) -> Result<()> {
    let config: Value =
        serde_json::from_slice(&read_file(&root.join("config.json"), MAX_FILE, false)?)?;
    let guarded = egress::enabled(&config);
    let first = xray_job()?.symlink_metadata().is_err();
    let value = xray_job_value(root)?;
    let args: Vec<String> = serde_json::from_value(value["ProgramArguments"].clone())?;
    // Off updates leave inactive launchd jobs alone. The next explicit On must
    // still refresh a native TUN/proxy supervisor, even with the egress guard off.
    if !first
        && !guarded
        && !args
            .first()
            .is_some_and(|value| value.ends_with("/bez-native-xray"))
    {
        return Ok(());
    }
    let runner = native_runner()?;
    if args.first().map(String::as_str) == runner.to_str()
        && args
            .get(1)
            .is_some_and(|mode| matches!(mode.as_str(), "run" | "proxy"))
        && value["AbandonProcessGroup"] != true
    {
        return Ok(());
    }
    write_xray_job(root, native_tun_arguments(&args))?;
    if loaded(root)? {
        stop_daemon(root)?;
    }
    Ok(())
}
#[derive(Debug, PartialEq, Eq)]
enum DaemonStart {
    Wait,
    Bootstrap,
    Kickstart,
}
fn daemon_start_action(status: i32, stdout: &str, stderr: &str) -> Result<DaemonStart> {
    if status == 0 {
        // launchctl can list a registered job whose process never started.
        // Look only at the shallowest state, not the nested Mach endpoint state.
        let states = || {
            stdout.lines().filter_map(|line| {
                let content = line.trim_start();
                let state = content.strip_prefix("state = ")?.trim();
                Some((line.len() - content.len(), state))
            })
        };
        let idle = states()
            .min_by_key(|(indent, _)| *indent)
            .is_some_and(|(indent, state)| {
                state == "not running"
                    && states().filter(|(other, _)| *other == indent).count() == 1
            });
        return Ok(if idle {
            DaemonStart::Kickstart
        } else {
            DaemonStart::Wait
        });
    }
    if launch_job_absence(status, stdout, stderr, LABEL) {
        return Ok(DaemonStart::Bootstrap);
    }
    Err(format!("cannot inspect the Bez Xray service (launchctl exit {status})").into())
}
#[cfg(test)]
mod daemon_start_tests {
    use super::*;

    #[test]
    fn loaded_idle_xray_requires_start_even_with_nested_active_state() {
        let out = "gui/501/com.bezrabotnyi.bez = {\n\tstate = not running\n\truns = 0\n\tproxy = {\n\t\tstate = active\n\t}\n}\n";
        assert_eq!(
            daemon_start_action(0, out, "").unwrap(),
            DaemonStart::Kickstart
        );
    }

    #[test]
    fn running_or_transitioning_xray_is_not_restarted() {
        for state in ["running", "spawn scheduled", "starting", "stopping"] {
            let out = format!("gui/501/com.bezrabotnyi.bez = {{\n\tstate = {state}\n}}\n");
            assert_eq!(daemon_start_action(0, &out, "").unwrap(), DaemonStart::Wait);
        }
    }

    #[test]
    fn nested_or_ambiguous_stopped_state_does_not_kickstart() {
        for out in [
            "job = {\n\tstate = running\n\tproxy = {\n\t\tstate = not running\n\t}\n}",
            "job = {\n\tstate = not running\n\tstate = running\n}",
        ] {
            assert_eq!(daemon_start_action(0, out, "").unwrap(), DaemonStart::Wait);
        }
    }

    #[test]
    fn only_a_proven_missing_job_is_bootstrapped() {
        let absent = format!(
            "Bad request.\nCould not find service \"{LABEL}\" in domain for user gui: 501\n"
        );
        assert_eq!(
            daemon_start_action(113, "", &absent).unwrap(),
            DaemonStart::Bootstrap
        );
        assert!(daemon_start_action(1, "", "Permission denied").is_err());
        assert!(daemon_start_action(
            113,
            "",
            "Could not find service \"other\" in domain for user gui: 501"
        )
        .is_err());
    }
}
pub(super) fn ensure_daemon(root: &Path) -> Result<()> {
    progress::step(root, ProgressStage::Connecting);
    check_stop()?;
    ensure_guard_supervisor(root)?;
    let launchctl = Path::new("/bin/launchctl");
    let target = launch_target();
    let observation = run(launchctl, &["print", &target], None, 4)?;
    let action = daemon_start_action(observation.status, &observation.stdout, &observation.stderr)?;
    check_stop()?;
    match action {
        DaemonStart::Bootstrap => {
            let plist = home()?
                .join("Library/LaunchAgents")
                .join(format!("{LABEL}.plist"));
            checked(
                launchctl,
                &[
                    "bootstrap",
                    &format!("gui/{}", uid()),
                    plist.to_str().ok_or("invalid plist path")?,
                ],
                None,
                8,
            )?;
        }
        DaemonStart::Kickstart => {
            // No -k: a concurrent launch must not force-restart an active proxy.
            let started = run(launchctl, &["kickstart", &target], None, 6)?;
            if started.status != 0 {
                let current = run(launchctl, &["print", &target], None, 4)?;
                if daemon_start_action(current.status, &current.stdout, &current.stderr)?
                    != DaemonStart::Wait
                {
                    return Err(format!(
                        "could not start the stopped Bez Xray service (launchctl exit {})",
                        started.status
                    )
                    .into());
                }
            }
        }
        DaemonStart::Wait => {}
    }
    wait_ports(root)
}
fn dns_state_present() -> bool {
    [
        "/Library/LaunchDaemons/com.bezrabotnyi.bez-smart-dns.plist",
        "/Library/Application Support/BezVPN/smart-dns-network.plist",
        "/Library/Application Support/BezVPN/smart-dns-pending.json",
        "/Library/Application Support/BezVPN/smart-dns-hosts",
        "/Library/Application Support/BezVPN/smart-dns.json",
        "/Library/Application Support/BezVPN/smart-dns-global",
        "/Library/Application Support/BezVPN/smart-dns-health-start",
        "/Library/Application Support/BezVPN/smart-dns-health-next",
    ]
    .iter()
    .any(|path| Path::new(path).symlink_metadata().is_ok())
}
pub(super) fn dns_off(root: &Path) -> Result<()> {
    if dns_state_present() {
        privileged("dns-off", None, 35)?;
        if dns_state_present() {
            return Err("Smart DNS restoration not confirmed".into());
        }
    }
    remove_if_exists(&root.join("service-smart-dns"))?;
    Ok(())
}
pub(super) fn xray_job() -> Result<PathBuf> {
    Ok(home()?
        .join("Library/LaunchAgents")
        .join(format!("{LABEL}.plist")))
}
/// The launchd job of the engine, or the one that a new installation starts with.
fn xray_job_value(root: &Path) -> Result<Value> {
    let path = xray_job()?;
    if path.symlink_metadata().is_err() {
        let log = home()?.join("Library/Logs/BezVPN.log");
        return Ok(json!({
            "Label": LABEL,
            "ProgramArguments": [root.join("bin/xray"), "run", "-config", root.join("config.json")],
            "RunAtLoad": true,
            "KeepAlive": true,
            "StandardOutPath": log,
            "StandardErrorPath": log,
        }));
    }
    let raw = checked(
        Path::new("/usr/bin/plutil"),
        &[
            "-convert",
            "json",
            "-o",
            "-",
            path.to_str().ok_or("invalid launchd path")?,
        ],
        None,
        4,
    )?;
    let value: Value = serde_json::from_str(&raw)?;
    if value["Label"] != LABEL {
        return Err("unexpected Xray launchd label".into());
    }
    Ok(value)
}
pub(super) fn native_tun_arguments(args: &[String]) -> bool {
    args.iter().any(|a| a.ends_with("/native-xray.py"))
        || (args
            .first()
            .is_some_and(|a| a.ends_with("/bez-native-xray"))
            && args.get(1).is_some_and(|mode| mode == "run"))
}
fn request_id() -> Result<String> {
    let s = secure_token()?;
    Ok(format!(
        "{}-{}-4{}-a{}-{}",
        &s[..8],
        &s[8..12],
        &s[13..16],
        &s[17..20],
        &s[20..32]
    ))
}
fn xray_job_is_native() -> Result<bool> {
    let path = xray_job()?;
    if !path.exists() {
        return Ok(false);
    }
    let raw = checked(
        Path::new("/usr/bin/plutil"),
        &[
            "-extract",
            "ProgramArguments",
            "json",
            "-o",
            "-",
            path.to_str().ok_or("invalid launchd path")?,
        ],
        None,
        4,
    )?;
    let args: Vec<String> = serde_json::from_str(&raw)?;
    Ok(native_tun_arguments(&args))
}
fn write_xray_job(root: &Path, native: bool) -> Result<()> {
    let mut value = xray_job_value(root)?;
    // launchd must reap the entire owned process group if the supervisor dies.
    value["AbandonProcessGroup"] = json!(false);
    value["ProgramArguments"] = if native {
        json!([
            native_runner()?,
            "run",
            root.join("bin/xray"),
            root.join("config.json")
        ])
    } else if egress::enabled(&serde_json::from_slice::<Value>(&read_file(
        &root.join("config.json"),
        MAX_FILE,
        false,
    )?)?) {
        json!([
            native_runner()?,
            "proxy",
            root.join("bin/xray"),
            root.join("config.json")
        ])
    } else {
        json!([
            root.join("bin/xray"),
            "run",
            "-config",
            root.join("config.json")
        ])
    };
    let temp = root.join(format!(".native-launch-{}.json", secure_token()?));
    atomic_write(&temp, &serde_json::to_vec(&value)?)?;
    let convert = checked(
        Path::new("/usr/bin/plutil"),
        &[
            "-convert",
            "xml1",
            "-o",
            "-",
            temp.to_str().ok_or("invalid launchd path")?,
        ],
        None,
        4,
    );
    remove_if_exists(&temp)?;
    let path = xray_job()?;
    let jobs = path.parent().ok_or("launchd folder absent")?;
    fs::create_dir_all(jobs)?;
    fs::create_dir_all(home()?.join("Library/Logs"))?;
    atomic_write(&path, convert?.as_bytes())
}
fn native_interface(root: &Path) -> Result<Option<String>> {
    native_interface_with_timeout(root, Duration::from_secs(3))
}
pub(super) fn native_interface_with_timeout(
    root: &Path,
    timeout: Duration,
) -> Result<Option<String>> {
    let runner = native_runner()?;
    if !runner.is_file() {
        return Ok(None);
    }
    let result = run_with_timeout(
        &runner,
        &[
            "status",
            root.join("config.json")
                .to_str()
                .ok_or("invalid config path")?,
        ],
        None,
        timeout,
    )?;
    let name = result.stdout.trim();
    if result.status == 0 && bez_platform::adapters::macos_xray::is_utun_name(name) {
        Ok(Some(name.into()))
    } else {
        Ok(None)
    }
}
pub(super) fn legacy_vpn_state_present() -> bool {
    [
        "/Library/LaunchDaemons/com.bezrabotnyi.bez-vpn.plist",
        "/Library/Application Support/BezVPN/vpn-tun.json",
        "/Library/Application Support/BezVPN/native-fallback-owner.json",
        "/Library/Application Support/BezVPN/native-fallback-pending.json",
    ]
    .iter()
    .any(|path| Path::new(path).symlink_metadata().is_ok())
}
fn legacy_vpn_loaded() -> Result<bool> {
    Ok(run(
        Path::new("/bin/launchctl"),
        &["print", "system/com.bezrabotnyi.bez-vpn"],
        None,
        4,
    )?
    .status
        == 0)
}
pub(crate) fn vpn_status() -> Result<VpnStatus> {
    if let Some(interface) = native_interface(&state_dir()?)? {
        return Ok(VpnStatus::NativeXray { interface });
    }
    let r = run(
        Path::new("/bin/launchctl"),
        &["print", "system/com.bezrabotnyi.bez-vpn"],
        None,
        4,
    )?;
    if r.status == 0 && r.stdout.contains("state = running") {
        Ok(VpnStatus::SingBox)
    } else if xray_job_is_native()?
        || Path::new("/Library/LaunchDaemons/com.bezrabotnyi.bez-vpn.plist").exists()
    {
        Ok(VpnStatus::Configured)
    } else {
        Ok(VpnStatus::Disabled)
    }
}
#[cfg(target_os = "macos")]
pub(super) fn guarded_recovery(root: &Path, episode: &str) -> Result<String> {
    use bez_domain::guarded_start::{Candidate, Decision, Network, Observation};
    use bez_runtime::{
        guarded_start_driver::{step, NativeTrial},
        guarded_start_journal::TrialJournal,
    };
    use std::{
        io,
        time::{SystemTime, UNIX_EPOCH},
    };

    struct OffOnly<'a>(&'a Path);
    fn no_activation() -> io::Error {
        io::Error::other("recovery cannot arm, activate, or confirm a route")
    }
    impl NativeTrial for OffOnly<'_> {
        fn now_ms(&self) -> u64 {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis()
                .try_into()
                .unwrap_or(u64::MAX)
        }
        fn shutdown_and_verify(&mut self) -> io::Result<()> {
            shutdown_verified(self.0).map_err(|error| io::Error::other(error.to_string()))
        }
        fn arm(&mut self, _: &Candidate, _: &Network, _: u64) -> io::Result<()> {
            Err(no_activation())
        }
        fn activate(&mut self, _: &Candidate, _: u64) -> io::Result<()> {
            Err(no_activation())
        }
        fn confirm_guard(&mut self, _: &Candidate, _: &Network) -> io::Result<()> {
            Err(no_activation())
        }
    }

    if episode.len() != 32
        || !episode
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err("invalid guarded startup episode identifier".into());
    }
    let mut journal = TrialJournal::open(&root.join("guarded-start").join(episode))?;
    let decision = step(
        &mut journal,
        &mut OffOnly(root),
        &[],
        None,
        Observation::Restarted,
    )?;
    Ok(format!(
        "{}\n",
        json!({
            "schema":"bez.guarded-recovery.v1",
            "offReadback": matches!(decision, Decision::ShutDown { .. })
        })
    ))
}
fn proxy_ownership_cleared(caps: &Value) -> bool {
    caps["state"] == "off"
        && caps["durableRestore"] == true
        && caps["writerStopped"] == true
        && caps["verified"] == true
        && caps["remainingOwnedGroups"].as_u64() == Some(0)
        && caps["uncertainGenerations"].as_u64() == Some(0)
}
fn launch_job_absence(status: i32, stdout: &str, stderr: &str, label: &str) -> bool {
    if status != 113 || !stdout.trim().is_empty() {
        return false;
    }
    let missing = format!("Could not find service \"{label}\" in domain ");
    let mut lines = stderr
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty());
    let first = lines.next().unwrap_or("");
    let message = if first == "Bad request." {
        lines.next().unwrap_or("")
    } else {
        first
    };
    message.starts_with(&missing) && lines.next().is_none()
}
pub(super) fn shutdown_verified(root: &Path) -> Result<()> {
    // Use the ordinary product Off path; never substitute stopping the GUI.
    shutdown(root)?;
    let proxy = root_proxy("proxy-capabilities", None)?;
    if !proxy_ownership_cleared(&proxy) || dns_state_present() || legacy_vpn_state_present() {
        return Err("Bez ownership still present or uncertain after shutdown".into());
    }
    // A nonzero launchctl status is not by itself evidence that a job is absent.
    for (target, label) in [
        (launch_target(), LABEL),
        (
            "system/com.bezrabotnyi.bez-vpn".into(),
            "com.bezrabotnyi.bez-vpn",
        ),
        (
            "system/com.bezrabotnyi.bez-smart-dns".into(),
            "com.bezrabotnyi.bez-smart-dns",
        ),
    ] {
        let reply = run(Path::new("/bin/launchctl"), &["print", &target], None, 4)?;
        if !launch_job_absence(reply.status, &reply.stdout, &reply.stderr, label) {
            return Err(format!("Bez shutdown could not verify absence of {label}").into());
        }
    }
    Ok(())
}
#[cfg(test)]
mod guarded_off_tests {
    use super::*;
    #[test]
    fn only_a_verified_zero_ownership_record_clears_the_proxy() {
        let safe = json!({"state":"off","verified":true,"durableRestore":true,"writerStopped":true,
                          "remainingOwnedGroups":0,"uncertainGenerations":0});
        assert!(proxy_ownership_cleared(&safe));
        for (field, value) in [
            ("remainingOwnedGroups", json!(1)),
            ("uncertainGenerations", json!(1)),
            ("state", json!("active")),
            ("writerStopped", json!(false)),
        ] {
            let mut changed = safe.clone();
            changed[field] = value;
            assert!(!proxy_ownership_cleared(&changed));
        }
        let mut incomplete = safe;
        incomplete
            .as_object_mut()
            .unwrap()
            .remove("uncertainGenerations");
        assert!(!proxy_ownership_cleared(&incomplete));
    }

    #[test]
    fn launchctl_must_identify_the_exact_absent_job() {
        let name = "com.bezrabotnyi.bez-vpn";
        let missing =
            format!("Bad request.\nCould not find service \"{name}\" in domain for system\n");
        assert!(launch_job_absence(113, "", &missing, name));
        assert!(!launch_job_absence(1, "", &missing, name));
        assert!(!launch_job_absence(
            113,
            "",
            &missing,
            "com.bezrabotnyi.bez"
        ));
        assert!(!launch_job_absence(113, "", "Permission denied", name));
        assert!(!launch_job_absence(
            113,
            "unexpected stdout",
            &missing,
            name
        ));
    }
}
pub(super) fn vpn_off_mode(root: &Path, resume_local: bool) -> Result<()> {
    cleanup_steps(vec![
        (
            "native Xray TUN",
            Box::new(|| {
                if xray_job_is_native()? {
                    let previous = read_file(&xray_job()?, MAX_FILE, false)?;
                    write_xray_job(root, false)?;
                    stop_daemon(root)?;
                    if resume_local && check_stop().is_ok() {
                        if let Err(error) = ensure_daemon(root) {
                            atomic_write(&xray_job()?, &previous)?;
                            let _ = ensure_daemon(root);
                            return Err(error);
                        }
                    }
                    if native_interface(root)?.is_some() {
                        return Err("native Xray TUN stop readback failed".into());
                    }
                }
                Ok(())
            }),
        ),
        (
            "sing-box VPN",
            Box::new(|| {
                if legacy_vpn_state_present() || legacy_vpn_loaded()? {
                    privileged("vpn-off", None, 45)?;
                    if legacy_vpn_state_present() || legacy_vpn_loaded()? {
                        return Err("VPN stop readback failed".into());
                    }
                }
                Ok(())
            }),
        ),
    ])
}
pub(super) fn wait_native_interface(
    timeout: Duration,
    mut observe: impl FnMut(Duration) -> Result<Option<String>>,
    mut stop: impl FnMut() -> Result<()>,
    mut now: impl FnMut() -> Instant,
    mut sleep: impl FnMut(Duration),
) -> Result<String> {
    let deadline = now() + timeout;
    loop {
        stop()?;
        let remaining = deadline.saturating_duration_since(now());
        if remaining.is_zero() {
            return Err("native Xray TUN did not become ready".into());
        }
        let observed = observe(remaining.min(Duration::from_secs(3)))?;
        stop()?;
        let remaining = deadline.saturating_duration_since(now());
        if remaining.is_zero() {
            return Err("native Xray TUN did not become ready".into());
        }
        if let Some(interface) = observed {
            return Ok(interface);
        }
        sleep(remaining.min(Duration::from_millis(100)));
    }
}
fn native_vpn_probe(root: &Path) -> Result<()> {
    let interface = wait_native_interface(
        NATIVE_XRAY_READY_TIMEOUT,
        |remaining| native_interface_with_timeout(root, remaining),
        check_stop,
        Instant::now,
        std::thread::sleep,
    )?;
    check_stop()?;
    let output = checked(
        Path::new("/usr/bin/curl"),
        &[
            "-q",
            "-4",
            "--noproxy",
            "*",
            "--silent",
            "--show-error",
            "--connect-timeout",
            "4",
            "--max-time",
            "8",
            "--output",
            "/dev/null",
            "--write-out",
            "%{http_code} %{remote_ip}",
            "https://t.me/",
        ],
        None,
        10,
    )?;
    check_stop()?;
    let mut fields = output.split_whitespace();
    let code = fields.next().ok_or("native VPN probe has no HTTP status")?;
    let peer = fields
        .next()
        .ok_or("native VPN probe has no peer")?
        .parse::<IpAddr>()?
        .to_string();
    if !code.starts_with(['2', '3']) {
        return Err("native VPN HTTPS check failed".into());
    }
    let route = checked(
        Path::new("/sbin/route"),
        &["-n", "get", "-inet", &peer],
        None,
        4,
    )?;
    if !route.lines().any(|l| {
        l.trim()
            .strip_prefix("interface:")
            .is_some_and(|v| v.trim() == interface)
    }) {
        return Err("native VPN probe did not use the owned tunnel".into());
    }
    check_stop()?;
    Ok(())
}
pub(super) fn vpn_on(root: &Path, requested: &str) -> Result<()> {
    check_stop()?;
    ensure_daemon(root)?;
    let native = match requested {
        "xray" => true,
        "sing-box" => false,
        "auto" => native_runner()?.is_file() && privileged("native-check", None, 4).is_ok(),
        _ => return Err("VPN backend must be auto|xray|sing-box".into()),
    };
    if native && native_interface(root)?.is_some() {
        return Ok(());
    }
    if native && !native_runner()?.is_file() {
        return Err("native Xray runner is not installed".into());
    }
    dns_off(root)?;
    let previous_job = read_file(&xray_job()?, MAX_FILE, false)?;
    let previous_native = xray_job_is_native()?;
    let previous_legacy = legacy_vpn_loaded()?;
    let action = (|| -> Result<()> {
        if native {
            privileged("native-check", None, 4)?;
            if previous_legacy {
                privileged("vpn-off", None, 30)?;
            }
            write_xray_job(root, true)?;
            restart_daemon(root)?;
            native_vpn_probe(root)?;
        } else {
            if previous_native {
                write_xray_job(root, false)?;
                restart_daemon(root)?;
            }
            let d = DesktopSnapshot::read(root)?;
            privileged("vpn-on", Some(format!("{}\n", d.socks_port).as_bytes()), 35)?;
            if !legacy_vpn_loaded()? {
                return Err("VPN activation was not verified".into());
            }
            let r = run(
                Path::new("/usr/bin/curl"),
                &[
                    "-q",
                    "--noproxy",
                    "*",
                    "-4",
                    "-fsS",
                    "--max-time",
                    "8",
                    "--output",
                    "/dev/null",
                    "https://www.google.com/generate_204",
                ],
                None,
                10,
            )?;
            if r.status != 0 {
                return Err("VPN traffic check failed".into());
            }
        }
        Ok(())
    })();
    if let Err(error) = action {
        let rollback = (|| -> Result<()> {
            if legacy_vpn_loaded()? {
                privileged("vpn-off", None, 30)?;
            }
            atomic_write(&xray_job()?, &previous_job)?;
            restart_daemon(root)?;
            if previous_native {
                native_vpn_probe(root)?;
            }
            if previous_legacy {
                let d = DesktopSnapshot::read(root)?;
                privileged("vpn-on", Some(format!("{}\n", d.socks_port).as_bytes()), 35)?;
                if !legacy_vpn_loaded()? {
                    return Err("previous VPN did not return".into());
                }
            }
            Ok(())
        })();
        return match rollback {
            Ok(()) => Err(format!("{error}; previous VPN restored").into()),
            Err(e) => Err(format!("{error}; rollback failed: {e}").into()),
        };
    }
    Ok(())
}
/// The package has it; an installation that came without a package has its own.
fn network_tool(root: &Path) -> PathBuf {
    let packaged = Path::new(SUPPORT).join("runtime/network-services");
    if packaged.is_file() {
        packaged
    } else {
        root.join("network-services")
    }
}
fn valid_service_id(id: &str) -> Result<()> {
    if id.len() != 36
        || !id.bytes().enumerate().all(|(i, b)| {
            if [8, 13, 18, 23].contains(&i) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
    {
        return Err("invalid network service identifier".into());
    }
    Ok(())
}
pub(super) fn network_payload(root: &Path) -> Result<Value> {
    let rows: Value = serde_json::from_str(&checked(&network_tool(root), &["list"], None, 8)?)?;
    if !rows.is_array() {
        return Err("network service snapshot is not an array".into());
    }
    let d = DesktopSnapshot::read(root)?;
    Ok(
        json!({"services":rows,"scopedDns":Path::new(HELPER).exists(),"ports":{"http":d.http_port,"socks":d.socks_port}}),
    )
}
pub(super) fn change_network_service(root: &Path, p: &Value) -> Result<String> {
    let id = p["id"].as_str().ok_or("missing service id")?;
    valid_service_id(id)?;
    let snapshot = network_payload(root)?;
    let row = snapshot["services"]
        .as_array()
        .and_then(|v| v.iter().find(|r| r["id"] == id))
        .ok_or("network service disappeared")?;
    let action = p["action"].as_str().ok_or("missing service action")?;
    let mode = p["mode"].as_str().ok_or("missing service mode")?;
    if action == "proxy" && row["canProxy"] == true && matches!(mode, "http" | "socks" | "off") {
        if mode != "off" {
            ensure_daemon(root)?;
        }
        let port = if mode == "http" {
            snapshot["ports"]["http"].as_u64()
        } else {
            snapshot["ports"]["socks"].as_u64()
        }
        .ok_or("invalid proxy port")?
        .to_string();
        checked(&network_tool(root), &["proxy", id, mode, &port], None, 20)?;
    } else if action == "dns"
        && row["canDns"] == true
        && matches!(mode, "smart" | "auto" | "custom" | "restore")
    {
        if mode == "smart" {
            smart_dns_on(root, Some(id))?;
        } else {
            if row["dns"] == json!(["127.0.0.1"]) && row["dnsPort"] == 28153 {
                privileged(
                    "dns-service-off",
                    Some(&serde_json::to_vec(&json!({"service":id}))?),
                    30,
                )?;
            }
            if mode != "restore" {
                let mut args = vec!["dns".to_string(), id.into(), mode.into()];
                if mode == "custom" {
                    let values = p["addresses"]
                        .as_array()
                        .filter(|v| !v.is_empty() && v.len() <= 16)
                        .ok_or("DNS requires 1 to 16 IP addresses")?;
                    for value in values {
                        args.push(
                            value
                                .as_str()
                                .ok_or("invalid DNS address")?
                                .parse::<IpAddr>()?
                                .to_string(),
                        );
                    }
                }
                checked(
                    &network_tool(root),
                    &args.iter().map(String::as_str).collect::<Vec<_>>(),
                    None,
                    20,
                )?;
            }
        }
    } else {
        return Err("network action is unavailable".into());
    }
    let observed = network_payload(root)?;
    let current = observed["services"]
        .as_array()
        .and_then(|v| v.iter().find(|r| r["id"] == id))
        .ok_or("network service disappeared after change")?;
    if action == "dns" && mode == "custom" && current["dns"] != p["addresses"] {
        return Err("DNS readback mismatch".into());
    }
    Ok(format!("{observed}\n"))
}
pub(super) fn network_status(brief: bool) -> Result<String> {
    let infrastructure = bez_platform::adapters::infrastructure::load_infrastructure()?;
    let home = infrastructure.routing.home_network.as_ref();
    let target = home
        .map(|network| network.probe_address.as_str())
        .unwrap_or("default");
    let route = checked(Path::new("/sbin/route"), &["-n", "get", target], None, 3)?;
    let field = |s: &str, k: &str| {
        s.lines()
            .find_map(|l| l.trim().strip_prefix(k).map(str::trim).map(str::to_owned))
    };
    let interface = field(&route, "interface:").unwrap_or_default();
    let home_net = if interface.starts_with("en") {
        let ip = run(
            Path::new("/usr/sbin/ipconfig"),
            &["getifaddr", &interface],
            None,
            3,
        )?
        .stdout
        .trim()
        .to_owned();
        let router = run(
            Path::new("/usr/sbin/ipconfig"),
            &["getoption", &interface, "router"],
            None,
            3,
        )?
        .stdout
        .trim()
        .to_owned();
        home.is_some_and(|network| network.matches(&ip, &router))
    } else {
        false
    };
    if brief {
        return Ok(format!("{}\n", if home_net { "home" } else { "external" }));
    }
    Ok(format!(
        "Сеть: {} ({interface})\n",
        if home_net {
            format!("Домашняя, шлюз {}", home.unwrap().gateway)
        } else {
            "Внешняя".to_owned()
        }
    ))
}
pub(super) fn hosts_apply(root: &Path, action: &str, confirmed: bool) -> Result<String> {
    if Path::new(SUPPORT).join("smart-dns-network.plist").exists() {
        return Err("switch off Smart DNS before changing hosts".into());
    }
    let target = if action == "sync" {
        let status = hosts_status(root)?;
        ["vpn2", "vusa", "fin"]
            .into_iter()
            .find(|edge| status.contains(&format!("selected edge: {edge}")))
            .unwrap_or("vusa")
    } else {
        action
    };
    if !matches!(target, "vpn2" | "vusa" | "fin" | "off") {
        return Err("hosts expects status|sync|vpn2|vusa|fin|off".into());
    }
    let op = format!(
        "hosts-{}{target}",
        if confirmed && target != "off" {
            "confirm-"
        } else {
            ""
        }
    );
    privileged(&op, None, 35)?;
    let observed = hosts_status(root)?;
    if target == "off" && !observed.contains("BEZ hosts: 0 active") {
        return Err("hosts removal readback failed".into());
    }
    if target != "off" && !observed.contains(&format!("selected edge: {target}")) {
        return Err("hosts edge readback failed".into());
    }
    if target == "off" {
        atomic_write(&root.join("hosts-disabled"), b"")?;
    } else {
        remove_if_exists(&root.join("hosts-disabled"))?;
    }
    hosts_status(root)
}
pub(super) fn health_settings() -> Result<Value> {
    let mut v = normalize_health(&optional_json(
        &Path::new(SUPPORT).join("smart-dns-health.json"),
        json!({}),
    )?)?;
    v["needsPrivileges"] = json!(!Path::new(HELPER).exists());
    Ok(v)
}
pub(super) fn smart_dns_on(root: &Path, service: Option<&str>) -> Result<()> {
    check_stop()?;
    if let Some(id) = service {
        valid_service_id(id)?;
    }
    privileged("dns-guard-check", None, 8)?;
    let vpns = checked(Path::new("/usr/sbin/scutil"), &["--nc", "list"], None, 4)?;
    if vpns
        .lines()
        .any(|s| s.contains("(Connected)") && s.contains("VPN"))
    {
        return Err("disable the other connected VPN before Smart DNS".into());
    }
    ensure_daemon(root)?;
    let rules = configuration::chosen_sites(root)?;
    let request = json!({"service":service.unwrap_or(""),"socksPort":DesktopSnapshot::read(root)?.socks_port,"rules":rules});
    // Compile once natively before giving any effect authority to the helper.
    bez_platform::policy::smart_dns::compile_smart_dns_config(
        &request,
        "macos",
        &Path::new(SUPPORT).join("smart-dns-cache.db"),
        DesktopSnapshot::read(root)?.socks_port,
    )?;
    if service.is_none() {
        vpn_off(root)?;
    }
    privileged(
        if service.is_some() {
            "dns-service-on"
        } else {
            "dns-on"
        },
        Some(&serde_json::to_vec(&request)?),
        45,
    )?;
    if !Path::new(SUPPORT).join("smart-dns-network.plist").exists() {
        return Err("Smart DNS readback missing; helper returned without durable state".into());
    }
    if let Some(id) = service {
        let data = network_payload(root)?;
        let observed = data["services"]
            .as_array()
            .and_then(|s| s.iter().find(|r| r["id"] == id))
            .ok_or("Smart DNS service disappeared")?;
        if observed["dns"] != json!(["127.0.0.1"]) || observed["dnsPort"] != 28153 {
            return Err("Smart DNS service readback mismatch".into());
        }
        atomic_write(&root.join("service-smart-dns"), b"")?;
    } else {
        let dns = checked(Path::new("/usr/sbin/scutil"), &["--dns"], None, 4)?;
        if !bez_platform::adapters::macos_smart_dns::system_dns_applied(&dns, "127.0.0.1", 28153) {
            let _ = privileged("dns-off", None, 35);
            return Err("Smart DNS resolver readback mismatch; restored".into());
        }
        restore_proxy(root)?;
        remove_if_exists(&root.join("service-smart-dns"))?;
    }
    Ok(())
}
pub(super) fn reading(root: &Path, d: &DesktopSnapshot) -> Result<SystemReading> {
    let network = match network_payload(root) {
        Ok(mut value) => {
            value["available"] = json!(true);
            value
        }
        Err(error) => {
            json!({"available":false,"state":"unknown","services":[],"ports":{"http":d.http_port,"socks":d.socks_port},
            "scopedDns":null,"error":error.to_string()})
        }
    };
    let proxy_result = checked(Path::new("/usr/sbin/scutil"), &["--proxy"], None, 4);
    let proxy = proxy_result.as_ref().map(String::as_str).unwrap_or("");
    let proxy_value = |key: &str| {
        proxy.lines().find_map(|line| {
            line.split_once(':')
                .filter(|(k, _)| k.trim() == key)
                .map(|(_, v)| v.trim().to_owned())
        })
    };
    let owned = |kind: &str, port: u16| {
        proxy_value(&format!("{kind}Enable")).as_deref() == Some("1")
            && proxy_value(&format!("{kind}Proxy")).as_deref() == Some("127.0.0.1")
            && proxy_value(&format!("{kind}Port")).as_deref() == Some(port.to_string().as_str())
    };
    let proxy_owned =
        owned("HTTP", d.http_port) || owned("HTTPS", d.http_port) || owned("SOCKS", d.socks_port);
    let global = d.socks_listening
        && ((d.proxy_mode == "http" && owned("HTTP", d.http_port) && owned("HTTPS", d.http_port))
            || (d.proxy_mode == "socks" && owned("SOCKS", d.socks_port)));
    let dns_configured = Path::new(SUPPORT).join("smart-dns-network.plist").exists();
    let dns_result = if dns_configured {
        checked(Path::new("/usr/sbin/scutil"), &["--dns"], None, 4).map(|dns| {
            bez_platform::adapters::macos_smart_dns::system_dns_applied(&dns, "127.0.0.1", 28153)
        })
    } else {
        Ok(false)
    };
    let dns_running = dns_configured
        && TcpStream::connect_timeout(
            &SocketAddr::from(([127, 0, 0, 1], 28153)),
            Duration::from_millis(100),
        )
        .is_ok();
    let dns_applied = dns_result.as_ref().is_ok_and(|value| *value);
    let vpn_result = vpn_status();
    let vpn = vpn_result
        .as_ref()
        .is_ok_and(|value| value.running() == Some(true));
    let uncertain = proxy_result.is_err()
        || dns_result.is_err()
        || (vpn_result.is_err() && d.vpn_configured)
        || (!d.socks_listening
            && (proxy_owned || dns_configured || d.vpn_configured || d.global_proxy_requested));
    let connection = if uncertain {
        "unknown"
    } else if !d.socks_listening {
        "off"
    } else if dns_applied && dns_running {
        "smart-dns"
    } else if vpn {
        "vpn"
    } else if global {
        "global"
    } else if d.global_proxy_requested || dns_configured {
        "unknown"
    } else {
        "local"
    };
    Ok(SystemReading {
        running: d.socks_listening,
        connection,
        proxy_managed: global,
        proxy_error: proxy_result.err().map(|error| error.to_string()),
        network,
        smart_dns: json!({"configured":dns_configured,"active":dns_applied&&dns_running,"running":dns_running,
            "state":if dns_applied&&dns_running{"running"}else if dns_result.is_err(){"unknown"}else if dns_configured{"configured"}else{"off"},
            "scoped":d.smart_dns_configured,"error":dns_result.err().map(|error|error.to_string())}),
    })
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct DnsScope {
    global: bool,
    services: Vec<String>,
}
pub(super) fn dns_scope(root: &Path) -> Result<Option<DnsScope>> {
    if !Path::new(SUPPORT).join("smart-dns-network.plist").exists() {
        return Ok(None);
    }
    let payload = network_payload(root)?;
    let mut services = payload["services"]
        .as_array()
        .ok_or("invalid services")?
        .iter()
        .filter(|r| r["dns"] == json!(["127.0.0.1"]) && r["dnsPort"] == 28153)
        .map(|r| {
            r["id"]
                .as_str()
                .map(str::to_owned)
                .ok_or_else(|| "invalid DNS service id".into())
        })
        .collect::<Result<Vec<_>>>()?;
    for id in &services {
        valid_service_id(id)?;
    }
    services.sort();
    if services.is_empty() {
        return Err("Smart DNS service ownership cannot be verified".into());
    }
    let global = Path::new(SUPPORT).join("smart-dns-global").exists();
    if !global && !root.join("service-smart-dns").exists() {
        return Err("Smart DNS scope cannot be verified".into());
    }
    Ok(Some(DnsScope { global, services }))
}
pub(super) fn apply_dns_scope(root: &Path, scope: &DnsScope, policy: &Value) -> Result<()> {
    if scope.global {
        privileged("dns-on", Some(&serde_json::to_vec(policy)?), 45)?;
        let observed = dns_scope(root)?.ok_or("Smart DNS missing after apply")?;
        for id in observed.services {
            if !scope.services.contains(&id) {
                privileged(
                    "dns-service-off",
                    Some(&serde_json::to_vec(&json!({"service":id}))?),
                    30,
                )?;
            }
        }
        remove_if_exists(&root.join("service-smart-dns"))?;
    } else {
        for id in &scope.services {
            let mut request = policy.clone();
            request["service"] = json!(id);
            privileged("dns-service-on", Some(&serde_json::to_vec(&request)?), 45)?;
        }
        atomic_write(&root.join("service-smart-dns"), b"")?;
    }
    if dns_scope(root)?.as_ref() != Some(scope) {
        return Err("Smart DNS scope readback mismatch".into());
    }
    Ok(())
}
fn known_legacy_helper() -> Result<bool> {
    let path = Path::new(HELPER);
    trusted_root_executable(path)?;
    if fs::metadata(path)?.len() > 131_072 {
        return Ok(false);
    }
    let Ok(script) = String::from_utf8(read_file(path, 131_072, false)?) else {
        return Ok(false);
    };
    let canonical = script.replace(
        &format!("--owner-uid {}", uid()),
        "--owner-uid __BEZ_PROXY_UID__",
    );
    Ok(
        bez_platform::runtime_update::hash_bytes(format!("{}\n", canonical.trim_end()).as_bytes())
            == tailscale::LEGACY_HELPER_SHA256,
    )
}
pub(super) fn tailscale_invoke(
    action: &str,
    config: Option<&bez_platform::adapters::tailscale_smart::ClientConfig>,
) -> Result<Value> {
    if action == "status" && known_legacy_helper()? {
        return Ok(
            json!({"schema":"bez.tailscale-smart.v1","action":"tailscale-smart-status",
            "uid":uid(),"verified":true,"capability":"unsupported","legacyHelperSha256":tailscale::LEGACY_HELPER_SHA256,
            "configured":false,"active":false,"source":"trusted-root-helper-dispatch"}),
        );
    }
    let input = config.map(serde_json::to_vec).transpose()?;
    let result = privileged(&format!("tailscale-smart-{action}"), input.as_deref(), 60)?;
    Ok(serde_json::from_str(&result.stdout)?)
}
pub(super) fn apply_health_settings(settings: &Value) -> Result<Value> {
    let reply = privileged(
        "dns-health-config",
        Some(&serde_json::to_vec(settings)?),
        30,
    )?;
    let observed = health_settings()?;
    for (key, value) in settings.as_object().ok_or("invalid health settings")? {
        if observed.get(key) != Some(value) {
            return Err("Smart DNS health settings readback mismatch".into());
        }
    }
    if reply.status != 0 {
        return Err("Smart DNS helper rejected settings".into());
    }
    Ok(observed)
}
pub(super) fn restore_service_dns(root: &Path, service: &str) -> Result<()> {
    valid_service_id(service)?;
    privileged(
        "dns-service-off",
        Some(&serde_json::to_vec(&json!({"service":service}))?),
        30,
    )?;
    if !Path::new(SUPPORT).join("smart-dns-network.plist").exists() {
        remove_if_exists(&root.join("service-smart-dns"))?;
    }
    Ok(())
}
/// Takes Smart DNS away before its next policy is applied.
pub(super) fn suspend_dns() -> Result<()> {
    privileged("dns-off", None, 35).map(|_| ())
}
pub(super) fn network_context() -> Option<Value> {
    None
}
/// Tailscale Smart answers through the privileged helper.
pub(super) const TAILSCALE_HELPER: bool = true;
/// launchd starts the engine itself after a login.
pub(super) fn resume_requested(_root: &Path) -> Result<bool> {
    Ok(false)
}
/// launchd runs the engine directly while no country guard is needed.
pub(super) fn unsupervised_engine_pid() -> Result<u32> {
    let pid = engine_pid(&state_dir()?)?;
    egress::owned_engine_process(pid)?;
    Ok(pid)
}
pub(super) fn engine_pid(_root: &Path) -> Result<u32> {
    let output = checked(
        Path::new("/bin/launchctl"),
        &["print", &launch_target()],
        None,
        3,
    )?;
    output
        .lines()
        .find_map(|line| {
            line.trim()
                .strip_prefix("pid = ")
                .and_then(|value| value.parse::<u32>().ok())
        })
        .filter(|value| *value > 1)
        .ok_or_else(|| "Xray launchd process is not observed".into())
}
#[cfg(target_os = "macos")]
pub(super) use macos_runtime::Snapshot as Consumers;

#[cfg(test)]
mod tunnel_tests {
    use super::*;

    #[test]
    fn proxy_supervisor_is_not_a_native_tun_job() {
        let args = |mode: &str| {
            vec![
                "/app/bez-native-xray".into(),
                mode.into(),
                "/app/xray".into(),
                "/app/config.json".into(),
            ]
        };
        assert!(!native_tun_arguments(&args("proxy")));
        assert!(native_tun_arguments(&args("run")));
        assert!(!native_tun_arguments(&args("status")));
        assert!(native_tun_arguments(&[
            "python3".into(),
            "/app/native-xray.py".into(),
            "run".into()
        ]));
    }

    #[test]
    fn native_tun_readiness_waits_for_route_ack_after_the_listener_is_ready() {
        let start = Instant::now();
        let elapsed = std::cell::Cell::new(Duration::ZERO);
        let observations = std::cell::Cell::new(0);
        // Actual canary: the SOCKS listener was ready while 179 routes were
        // still being installed. No valid state exists before the final ACK.
        let result = wait_native_interface(
            NATIVE_XRAY_READY_TIMEOUT,
            |_| {
                observations.set(observations.get() + 1);
                Ok((elapsed.get() >= Duration::from_secs(18)).then(|| "utun5".into()))
            },
            || Ok(()),
            || start + elapsed.get(),
            |delay| elapsed.set(elapsed.get() + delay),
        )
        .expect("a still-live route phase must be allowed to publish its verified state");
        assert_eq!(result, "utun5");
        assert_eq!(elapsed.get(), Duration::from_secs(18));
        assert!(observations.get() > 1);
    }

    #[test]
    fn native_tun_readiness_bounds_absent_stale_and_late_status() {
        let start = Instant::now();
        let elapsed = std::cell::Cell::new(Duration::ZERO);
        let limit = Duration::from_millis(350);
        let error = wait_native_interface(
            limit,
            |remaining| {
                assert!(remaining <= limit.saturating_sub(elapsed.get()));
                // Absent, stale-PID and invalid-interface status all fail the
                // native adapter readback and cannot certify a working TUN.
                Ok(None)
            },
            || Ok(()),
            || start + elapsed.get(),
            |delay| elapsed.set(elapsed.get() + delay),
        )
        .unwrap_err();
        assert!(error.to_string().contains("did not become ready"));
        assert_eq!(elapsed.get(), limit);

        elapsed.set(Duration::ZERO);
        let error = wait_native_interface(
            limit,
            |_| {
                elapsed.set(limit);
                Ok(Some("utun5".into()))
            },
            || Ok(()),
            || start + elapsed.get(),
            |_| panic!("late status must fail before another wait"),
        )
        .unwrap_err();
        assert!(error.to_string().contains("did not become ready"));
    }

    #[test]
    fn native_tun_readiness_honors_stop_before_and_after_a_probe() {
        let start = Instant::now();
        for stop_during_probe in [false, true] {
            let stopped = std::cell::Cell::new(!stop_during_probe);
            let observations = std::cell::Cell::new(0);
            let error = wait_native_interface(
                NATIVE_XRAY_READY_TIMEOUT,
                |_| {
                    observations.set(observations.get() + 1);
                    stopped.set(true);
                    Ok(Some("utun5".into()))
                },
                || {
                    if stopped.get() {
                        Err("STOP latch".into())
                    } else {
                        Ok(())
                    }
                },
                || start,
                |_| panic!("STOP must not wait or accept a ready result"),
            )
            .unwrap_err();
            assert_eq!(error.to_string(), "STOP latch");
            assert_eq!(observations.get(), usize::from(stop_during_probe));
        }
    }
}
pub(super) fn wait_ports(root: &Path) -> Result<()> {
    progress::step(root, ProgressStage::Verifying);
    let d = DesktopSnapshot::read(root)?;
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if [d.socks_port, d.http_port].iter().all(|port| {
            TcpStream::connect_timeout(
                &SocketAddr::from(([127, 0, 0, 1], *port)),
                Duration::from_millis(120),
            )
            .is_ok()
        }) {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err("Xray did not open local proxy ports".into());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

pub(super) fn base_dir() -> Result<PathBuf> {
    Ok(home()?.join("Library/Application Support/BezVPN"))
}
pub(super) fn log_file(_root: &Path) -> Result<PathBuf> {
    Ok(home()?.join("Library/Logs/BezVPN.log"))
}
pub(crate) fn vpn_installed() -> bool {
    Path::new("/Library/PrivilegedHelperTools/com.bezrabotnyi.bez").is_file()
}
pub(super) fn vpn_setup(_root: &Path) -> Result<()> {
    Err("на Mac полный VPN разрешает команда bez setup-privileges".into())
}
pub(super) fn kill_switch(_root: &Path) -> bool {
    false
}
pub(super) fn tunnel_offer(_root: &Path) -> VpnOffer {
    VpnOffer::default()
}
pub(super) fn guarded(_root: &Path) -> bool {
    false
}
pub(super) fn set_kill_switch(_root: &Path, _on: bool) -> Result<()> {
    Err("на Mac kill switch пока недоступен".into())
}
pub(super) fn refusal(_words: &[&str]) -> Option<&'static str> {
    None
}
pub(super) fn stop_mark() -> Result<PathBuf> {
    Ok(home()?.join("Library/Application Support/BezCanary/STOP.json"))
}

//! macOS: launchd, the privileged helper, system proxy, Smart DNS and tunnels.
//! Policy, selection and probing stay in the modules every system shares.
use super::*;
use bez_platform::adapters::macos_xray::{
    DNS_SERVICE, HELPER, NATIVE_XRAY_READY_TIMEOUT, TUNNEL_SERVICE,
};
use bez_platform::policy::release::is_program;

const SUPPORT: &str = "/Library/Application Support/BezVPN";
/// How launchd calls a service of the whole computer, and where it is written.
pub(super) fn system_target(service: &str) -> String {
    format!("system/{service}")
}
pub(super) fn system_plist(service: &str) -> PathBuf {
    Path::new("/Library/LaunchDaemons").join(format!("{service}.plist"))
}
mod engine_name;
pub(super) use engine_name::{engine_label, is_engine_label, name_by_label, xray_job, LABEL};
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
pub(super) fn privileged(
    action: &str,
    input: Option<&[u8]>,
    seconds: u64,
) -> Result<ProcessResult> {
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
/// Asks the installed package for something that it does by itself, without a
/// password. The answer is for people.
pub(crate) fn ask_package(action: &str, input: Option<&[u8]>, seconds: u64) -> Result<()> {
    trusted_root_executable(Path::new(HELPER))?;
    let words = ["-k", "-n", HELPER, action];
    let result = run(Path::new("/usr/bin/sudo"), &words, input, seconds)?;
    if result.status == 0 {
        return Ok(());
    }
    let reason = result.stderr.trim();
    let reason = reason.strip_prefix("bezvpn-engine: ").unwrap_or(reason);
    Err(reason.chars().take(600).collect::<String>().into())
}
fn root_proxy(action: &str, request: Option<&Value>) -> Result<Value> {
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
                    network(root, &["restore-proxies"], 15)?;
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
    format!("gui/{}/{}", uid(), engine_label())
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
        && (value["Label"] == LABEL || loaded(root)?)
        && !args
            .first()
            .is_some_and(|value| is_program(value, TUNNEL_PROGRAM))
    {
        return Ok(());
    }
    let runner = native_runner()?;
    if args.first().map(String::as_str) == runner.to_str()
        && args
            .get(1)
            .is_some_and(|mode| matches!(mode.as_str(), "run" | "proxy"))
        && value["AbandonProcessGroup"] != true
        && value["Label"] == LABEL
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
fn daemon_start_action(
    status: i32,
    stdout: &str,
    stderr: &str,
    label: &str,
) -> Result<DaemonStart> {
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
    if launch_job_absence(status, stdout, stderr, label) {
        return Ok(DaemonStart::Bootstrap);
    }
    Err(format!("cannot inspect the BezVPN Xray service (launchctl exit {status})").into())
}
#[cfg(test)]
mod daemon_start_tests;
pub(super) fn ensure_daemon(root: &Path) -> Result<()> {
    progress::step(root, ProgressStage::Connecting);
    check_stop()?;
    ensure_guard_supervisor(root)?;
    let launchctl = Path::new("/bin/launchctl");
    let target = launch_target();
    let observation = run(launchctl, &["print", &target], None, 4)?;
    let action = daemon_start_action(
        observation.status,
        &observation.stdout,
        &observation.stderr,
        engine_label(),
    )?;
    check_stop()?;
    match action {
        DaemonStart::Bootstrap => {
            let plist = name_by_label()?;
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
                if daemon_start_action(
                    current.status,
                    &current.stdout,
                    &current.stderr,
                    engine_label(),
                )? != DaemonStart::Wait
                {
                    return Err(format!(
                        "could not start the stopped BezVPN Xray service (launchctl exit {})",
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
        "smart-dns-network.plist",
        "smart-dns-pending.json",
        "smart-dns-hosts",
        "smart-dns.json",
        "smart-dns-global",
        "smart-dns-health-start",
        "smart-dns-health-next",
    ]
    .iter()
    .map(|name| Path::new(SUPPORT).join(name))
    .chain([system_plist(DNS_SERVICE)])
    .any(|path| path.symlink_metadata().is_ok())
}
/// Its own check has turned Smart DNS off, not the person.
pub(super) fn smart_dns_gave_up() -> bool {
    Path::new(SUPPORT).join("smart-dns-gave-up").exists()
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
    if !is_engine_label(&value["Label"]) {
        return Err("unexpected Xray launchd label".into());
    }
    Ok(value)
}
pub(super) fn native_tun_arguments(args: &[String]) -> bool {
    args.iter().any(|a| a.ends_with("/native-xray.py"))
        || (args.first().is_some_and(|a| is_program(a, TUNNEL_PROGRAM))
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
    value["Label"] = json!(LABEL);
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
mod full;
pub(crate) use full::{
    legacy_vpn_state_present, native_interface_with_timeout, vpn_off_mode, vpn_on, vpn_status,
    wait_native_interface,
};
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
        return Err("BezVPN ownership still present or uncertain after shutdown".into());
    }
    // A nonzero launchctl status is not by itself evidence that a job is absent.
    for (target, label) in [
        (launch_target(), engine_label()),
        (system_target(TUNNEL_SERVICE), TUNNEL_SERVICE),
        (system_target(DNS_SERVICE), DNS_SERVICE),
    ] {
        let reply = run(Path::new("/bin/launchctl"), &["print", &target], None, 4)?;
        if !launch_job_absence(reply.status, &reply.stdout, &reply.stderr, label) {
            return Err(format!("BezVPN shutdown could not verify absence of {label}").into());
        }
    }
    Ok(())
}
#[cfg(test)]
mod guarded_off_tests;
const NETWORK: &str = "--mac-network";
/// Asks a second copy of this program, because macOS may not answer for minutes.
fn network(root: &Path, words: &[&str], seconds: u64) -> Result<String> {
    let root = root.to_str().ok_or("invalid state directory")?;
    let words = [&[NETWORK, root], words].concat();
    let answer = run(&std::env::current_exe()?, &words, None, seconds)?;
    if answer.status == 0 {
        Ok(answer.stdout)
    } else {
        Err(answer.stderr.trim().to_owned().into())
    }
}
/// The second copy.
#[cfg(target_os = "macos")]
pub(crate) fn change_network(arguments: &[String]) -> Option<i32> {
    let words = arguments.iter().map(String::as_str).collect::<Vec<_>>();
    let [NETWORK, root, words @ ..] = &words[..] else {
        return None;
    };
    let file = Path::new(root).join("service-proxies.plist");
    Some(
        match bez_platform::adapters::mac_services::run(&file, words) {
            Ok(answer) => {
                print!("{answer}");
                0
            }
            Err(error) => {
                eprintln!("{error}");
                1
            }
        },
    )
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
    let rows: Value = serde_json::from_str(&network(root, &["list"], 8)?)?;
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
        network(root, &["proxy", id, mode, &port], 20)?;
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
                let args = args.iter().map(String::as_str).collect::<Vec<_>>();
                network(root, &args, 20)?;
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
mod names;
pub(crate) use names::{
    apply_dns_scope, apply_health_settings, dns_scope, health_settings, hosts_apply,
    restore_service_dns, smart_dns_on, tailscale_invoke,
};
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
pub(super) fn network_context() -> Option<Value> {
    None
}
/// Tailscale Smart answers through the privileged helper.
pub(super) const TAILSCALE_HELPER: bool = true;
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
mod tunnel_tests;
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
    Path::new(HELPER).is_file()
}
pub(super) fn vpn_setup(_root: &Path) -> Result<()> {
    Err("на Mac полный VPN разрешает команда bezvpn setup-privileges".into())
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

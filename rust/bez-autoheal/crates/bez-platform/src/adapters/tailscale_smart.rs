//! Selective Smart transport through an existing Tailscale subnet router.
//! The adapter owns only explicit Smart domain resolvers and accept-routes.
//! It never selects an exit node or replaces the OS's default resolver.
use crate::runtime_update::hash_bytes as hex_hash;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const OWNER: &str = "Bez Tailscale Smart";
const JOURNAL: &str = "tailscale-smart-state.json";
const RESOLVER_PREFIX: &str = "/etc/resolver/bez-tailscale-";
const MAX_CAPTURE: u64 = 8 * 1024 * 1024;
const COMMAND_TIMEOUT: Duration = Duration::from_secs(20);
// Native ARM64 NRPT reads already take about 20s; mutations also change rules
// and flush the cache. Keep their finite budget separate from ordinary CLI calls.
const NRPT_MUTATION_TIMEOUT: Duration = Duration::from_secs(45);
mod plan;
pub use plan::*;
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ClientJournal {
    schema: u32,
    phase: String,
    self_id: String,
    platform: ClientPlatform,
    config: ClientConfig,
    previous_accept_routes: bool,
    previous_prefs_hash: String,
    applied_prefs_hash: Option<String>,
    resolvers: Vec<ResolverFile>,
    nrpt_rules: Vec<Value>,
}
fn executable() -> Result<PathBuf, String> {
    let candidates: Vec<PathBuf> = if cfg!(target_os = "windows") {
        vec![PathBuf::from(r"C:\Program Files\Tailscale\tailscale.exe")]
    } else if cfg!(target_os = "macos") {
        vec![
            "/usr/local/bin/tailscale",
            "/opt/homebrew/bin/tailscale",
            "/Applications/Tailscale.app/Contents/MacOS/Tailscale",
        ]
        .into_iter()
        .map(PathBuf::from)
        .collect()
    } else {
        vec!["/usr/bin/tailscale", "/usr/local/bin/tailscale"]
            .into_iter()
            .map(PathBuf::from)
            .collect()
    };
    candidates
        .into_iter()
        .find(|p| p.is_file())
        .ok_or_else(|| "Tailscale CLI is not installed".into())
}
struct TailscaleCli {
    path: PathBuf,
    owner_uid: Option<u32>,
}
impl TailscaleCli {
    fn run(&self, args: &[&str]) -> Result<String, String> {
        if let Some(uid) = self.owner_uid {
            // The privileged broker owns DNS, but third-party Tailscale code
            // always runs with the installer's ordinary account privileges.
            let account = format!("#{uid}");
            let path = self.path.to_str().ok_or("invalid Tailscale CLI path")?;
            let mut command = vec!["-n", "-H", "-u", &account, "--", path];
            command.extend_from_slice(args);
            capture(Path::new("/usr/bin/sudo"), &command, None)
        } else {
            capture(&self.path, args, None)
        }
    }
}

fn capture(program: &Path, args: &[&str], input: Option<&[u8]>) -> Result<String, String> {
    capture_with_timeout(program, args, input, COMMAND_TIMEOUT)
}
fn capture_with_timeout(
    program: &Path,
    args: &[&str],
    input: Option<&[u8]>,
    timeout: Duration,
) -> Result<String, String> {
    let mut command = Command::new(program);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x0800_0000);
    }
    let child = command
        .args(args)
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("cannot start {}: {e}", program.display()))?;
    capture_child(child, program, args, input, timeout)
}
fn capture_child(
    mut child: std::process::Child,
    program: &Path,
    args: &[&str],
    input: Option<&[u8]>,
    timeout: Duration,
) -> Result<String, String> {
    let stdout = child.stdout.take().ok_or("cannot capture command output")?;
    let stderr = child.stderr.take().ok_or("cannot capture command errors")?;
    let out = thread::spawn(move || {
        let mut bytes = Vec::new();
        let _ = stdout.take(MAX_CAPTURE).read_to_end(&mut bytes);
        bytes
    });
    let err = thread::spawn(move || {
        let mut bytes = Vec::new();
        let _ = stderr.take(MAX_CAPTURE).read_to_end(&mut bytes);
        bytes
    });
    if let Some(input) = input {
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(input).map_err(|e| e.to_string())?;
        }
    }
    let deadline = Instant::now() + timeout;
    let status = loop {
        if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            let _ = out.join();
            let _ = err.join();
            return Err(format!("{} command timed out", program.display()));
        }
        thread::sleep(Duration::from_millis(50));
    };
    let bytes = out.join().map_err(|_| "command output reader failed")?;
    let _ = err.join();
    if !status.success() {
        // Never leak login URLs, authentication tokens or raw preferences.
        return Err(format!(
            "{} {} failed with {status}",
            program.display(),
            args.first().unwrap_or(&"")
        ));
    }
    String::from_utf8(bytes).map_err(|_| "command returned non-UTF8 output".into())
}
fn ts_json(binary: &TailscaleCli, args: &[&str]) -> Result<Value, String> {
    serde_json::from_str(&binary.run(args)?).map_err(|e| format!("invalid Tailscale JSON: {e}"))
}
fn observe(binary: &TailscaleCli) -> Result<(Observation, Value), String> {
    let status = ts_json(binary, &["status", "--json"])?;
    let prefs = ts_json(binary, &["debug", "prefs"])?;
    Ok((Observation::from_json(&status, &prefs)?, prefs))
}
fn prefs_hash(prefs: &Value) -> String {
    // Limit CAS to stable preferences, never dynamic keys/timestamps.
    hex_hash(
        serde_json::to_string(&json!({
            "RouteAll":prefs.get("RouteAll"),"WantRunning":prefs.get("WantRunning"),
            "ExitNodeID":prefs.get("ExitNodeID"),"ExitNodeIP":prefs.get("ExitNodeIP"),
            "CorpDNS":prefs.get("CorpDNS"),"ControlURL":prefs.get("ControlURL")
        }))
        .unwrap_or_default()
        .as_bytes(),
    )
}
fn atomic_json(path: &Path, value: &impl Serialize) -> Result<(), String> {
    let parent = path.parent().ok_or("state path has no parent")?;
    fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    if fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err("state path is a symlink".into());
    }
    let temp = parent.join(format!(
        ".tailscale-smart-{}-{}.tmp",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&temp).map_err(|e| e.to_string())?;
    let bytes = serde_json::to_vec_pretty(value).map_err(|e| e.to_string())?;
    let result = (|| {
        file.write_all(&bytes)?;
        file.sync_all()?;
        fs::rename(&temp, path)?;
        Ok::<_, std::io::Error>(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result.map_err(|e| e.to_string())
}
fn write_owned(file: &ResolverFile) -> Result<(), String> {
    let path = Path::new(&file.path);
    let parent = path.parent().ok_or("resolver has no parent")?;
    fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    let temp = parent.join(format!(
        ".bez-tailscale-{}-{}.tmp",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o644);
    }
    let mut output = opts.open(&temp).map_err(|e| e.to_string())?;
    let result = (|| -> Result<(), std::io::Error> {
        output.write_all(file.contents.as_bytes())?;
        output.sync_all()?;
        // Atomic publish without replacing an administrator's racing file.
        fs::hard_link(&temp, path)?;
        Ok(())
    })();
    let _ = fs::remove_file(&temp);
    result.map_err(|e| format!("cannot create scoped resolver {}: {e}", file.path))
}
fn resolver_matches(file: &ResolverFile) -> Result<bool, String> {
    let path = Path::new(&file.path);
    if !file.path.starts_with(RESOLVER_PREFIX) {
        return Err("invalid owned resolver path in journal".into());
    }
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
            Err(format!("resolver ownership changed: {}", file.path))
        }
        Ok(_) => Ok(fs::read(path).map_err(|e| e.to_string())? == file.contents.as_bytes()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.to_string()),
    }
}
mod windows_names;
use windows_names::*;
#[cfg(windows)]
pub use windows_names::{observe_windows_client, windows_client_state, windows_smart_checkpoint};
fn flush_dns(platform: ClientPlatform) {
    if platform == ClientPlatform::Macos {
        let _ = capture(Path::new("/usr/bin/dscacheutil"), &["-flushcache"], None);
        let _ = capture(
            Path::new("/usr/bin/killall"),
            &["-HUP", "mDNSResponder"],
            None,
        );
    }
}
fn validate_journal(journal: &ClientJournal) -> Result<(), String> {
    if journal.schema != 1 || journal.platform != ClientPlatform::current() {
        return Err("unsupported or foreign-platform Smart journal".into());
    }
    if !matches!(journal.phase.as_str(), "prepared" | "active" | "restoring") {
        return Err("unsupported Smart transaction phase".into());
    }
    let empty = Observation {
        backend_state: String::new(),
        accept_routes: false,
        peers: Vec::new(),
        self_id: String::new(),
    };
    let expected = client_plan(&journal.config, &empty, journal.platform)?;
    if journal.resolvers != expected.resolvers {
        return Err(
            "journal resolver paths/content do not match the declared Smart configuration".into(),
        );
    }
    if journal
        .nrpt_rules
        .iter()
        .any(|r| !nrpt_rule_allowed(r, &expected))
    {
        return Err("journal NRPT scope does not match the declared Smart configuration".into());
    }
    Ok(())
}
fn load_journal(path: &Path) -> Result<Option<ClientJournal>, String> {
    match fs::read(path) {
        Ok(bytes) => {
            let mut j: ClientJournal = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
            if j.platform == ClientPlatform::Windows {
                // Canonicalize historical PowerShell IPAddress representation in memory.
                // The journal file is untouched until the existing validated transaction.
                j.nrpt_rules = normalize_nrpt_rules(Value::Array(j.nrpt_rules))?;
            }
            validate_journal(&j)?;
            Ok(Some(j))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.to_string()),
    }
}

fn restore_prefs_match(journal: &ClientJournal, prefs: &Value) -> bool {
    prefs.get("RouteAll").and_then(Value::as_bool) == Some(true)
        || (matches!(journal.phase.as_str(), "prepared" | "restoring")
            && prefs.get("RouteAll").and_then(Value::as_bool)
                == Some(journal.previous_accept_routes))
}
fn restored_preferences(journal: &ClientJournal, current: &Value) -> Result<Value, String> {
    if !restore_prefs_match(journal, current) {
        return Err("Tailscale route acceptance changed after Smart activation".into());
    }
    let mut expected = current.clone();
    expected["RouteAll"] = Value::Bool(journal.previous_accept_routes);
    Ok(expected)
}

fn same_config(left: &ClientConfig, right: &ClientConfig) -> Result<bool, String> {
    Ok(tailnet_ip(&left.gateway)? == tailnet_ip(&right.gateway)?
        && normalize_prefixes(&left.prefixes)? == normalize_prefixes(&right.prefixes)?
        && normalize_domains(&left.domains)? == normalize_domains(&right.domains)?)
}

fn installed_dns_matches(journal: &ClientJournal) -> Result<bool, String> {
    for file in &journal.resolvers {
        if !resolver_matches(file)? {
            return Ok(false);
        }
    }
    if journal.platform == ClientPlatform::Windows && nrpt_read()? != journal.nrpt_rules {
        return Ok(false);
    }
    Ok(true)
}
fn restore_client(binary: &TailscaleCli, path: &Path) -> Result<Value, String> {
    let Some(mut journal) = load_journal(path)? else {
        return Ok(json!({"restored":true,"changed":false}));
    };
    let (observed, prefs) = observe(binary)?;
    if observed.self_id != journal.self_id {
        return Err(
            "Tailscale device identity changed; refusing to restore another profile".into(),
        );
    }
    // Only RouteAll is owned. Preserve another client's new exit node, DNS,
    // shields and every other current preference while restoring that field.
    let expected_prefs = restored_preferences(&journal, &prefs)?;
    for file in &journal.resolvers {
        if Path::new(&file.path).exists() && !resolver_matches(file)? {
            return Err(format!(
                "scoped resolver changed after activation: {}",
                file.path
            ));
        }
    }
    let windows_rules = if journal.platform == ClientPlatform::Windows {
        nrpt_read()?
    } else {
        Vec::new()
    };
    let empty = Observation {
        backend_state: String::new(),
        accept_routes: false,
        peers: Vec::new(),
        self_id: String::new(),
    };
    let expected = client_plan(&journal.config, &empty, journal.platform)?;
    if windows_rules
        .iter()
        .any(|r| !nrpt_rule_allowed(r, &expected))
    {
        return Err("foreign NRPT scope appeared during the Smart transaction".into());
    }
    if journal.phase == "active" && windows_rules != journal.nrpt_rules {
        return Err("Smart NRPT rules changed after activation".into());
    }
    journal.phase = "restoring".into();
    atomic_json(path, &journal)?;
    if journal.platform == ClientPlatform::Windows {
        nrpt_remove(&windows_rules)?;
    }
    for file in &journal.resolvers {
        if resolver_matches(file)? {
            fs::remove_file(&file.path).map_err(|e| e.to_string())?;
        }
    }
    if !journal.previous_accept_routes && observed.accept_routes {
        binary.run(&["set", "--accept-routes=false"])?;
    }
    let (after, after_prefs) = observe(binary)?;
    if after.self_id != journal.self_id || after_prefs != expected_prefs {
        return Err("Tailscale preferences changed concurrently during restore; foreign settings were preserved; retry reconciliation".into());
    }
    flush_dns(journal.platform);
    fs::remove_file(path).map_err(|e| e.to_string())?;
    Ok(json!({"restored":true,"changed":true}))
}

struct ClientLock {
    _file: fs::File,
}
fn lock_client(state_dir: &Path) -> Result<ClientLock, String> {
    fs::create_dir_all(state_dir).map_err(|e| e.to_string())?;
    let path = state_dir.join("tailscale-smart.lock");
    if fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err("Smart transaction lock is a symlink".into());
    }
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.share_mode(0);
    }
    let file = options
        .open(path)
        .map_err(|e| format!("cannot acquire Smart transaction lock: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err("another Smart transaction is running".into());
        }
    }
    Ok(ClientLock { _file: file })
}
fn macos_route_matches_prefix(output: &str, prefix: &str) -> bool {
    let Some((address, bits)) = prefix.split_once('/') else {
        return false;
    };
    let field = |key: &str| {
        output.lines().find_map(|line| {
            let (name, value) = line.trim().split_once(':')?;
            (name == key).then(|| value.trim())
        })
    };
    if field("destination") != Some(address) {
        return false;
    }
    matches!(
        (bits, field("mask")),
        ("32", None | Some("255.255.255.255")) | ("15", Some("255.254.0.0"))
    )
}

fn macos_routes_owned_by_tailscale(
    plan: &ClientPlan,
    mut lookup: impl FnMut(&str) -> Result<String, String>,
) -> Result<(), String> {
    let mut route = |ip: &str| -> Result<(String, String), String> {
        let output = lookup(ip)?;
        let interface = output
            .lines()
            .find_map(|line| {
                line.trim()
                    .strip_prefix("interface:")
                    .map(|s| s.trim().to_owned())
            })
            .ok_or_else(|| format!("no OS route interface for {ip}"))?;
        Ok((interface, output))
    };
    let (gateway_interface, _) = route(&plan.gateway)?;
    if !gateway_interface.starts_with("utun") {
        return Err("gateway OS route is not a Tailscale tunnel; preserve existing routes".into());
    }
    for prefix in &plan.prefixes {
        // Darwin's route utility can treat the network address as a
        // network lookup and return the default route despite an installed
        // /15. Probe an interior host, then verify the exact prefix/mask.
        let address = if prefix == "198.18.0.0/15" {
            "198.18.0.1"
        } else {
            prefix.split('/').next().ok_or("invalid synthetic prefix")?
        };
        let (interface, details) = route(address)?;
        if interface != gateway_interface || !macos_route_matches_prefix(&details, prefix) {
            return Err(format!("Smart subnet route {prefix} is not installed on the selected Tailscale interface; preserve other route owners"));
        }
    }

    Ok(())
}

fn routes_owned_by_tailscale(plan: &ClientPlan, platform: ClientPlatform) -> Result<(), String> {
    if platform == ClientPlatform::Macos {
        macos_routes_owned_by_tailscale(plan, |ip| {
            capture(Path::new("/sbin/route"), &["-n", "get", ip], None)
        })?;
    } else if platform == ClientPlatform::Windows {
        powershell("$ErrorActionPreference='Stop'; $p=[Console]::In.ReadToEnd()|ConvertFrom-Json; function IndexFor($ip){ $r=@(Find-NetRoute -RemoteIPAddress $ip -ErrorAction Stop); $i=@($r|Where-Object {$null -ne $_.InterfaceIndex}|Select-Object -ExpandProperty InterfaceIndex -Unique); if($i.Count -ne 1){throw 'Ambiguous route ownership'}; return $i[0] }; $g=IndexFor $p.gateway; foreach($row in $p.routes){$r=@(Find-NetRoute -RemoteIPAddress $row.address -ErrorAction Stop); $exact=@($r|Where-Object {$_.DestinationPrefix -eq $row.prefix}); if((IndexFor $row.address) -ne $g -or $exact.Count -ne 1){throw 'Smart subnet route is not installed on the selected Tailscale interface'}}; '{\"verified\":true}'",
            &json!({"gateway":plan.gateway,"routes":plan.prefixes.iter().filter_map(|s|s.split('/').next().map(|address|json!({"address":address,"prefix":s}))).collect::<Vec<_>>()}))?;
    }
    Ok(())
}
/// Native CLI entry point. The state directory belongs to this application.
/// Apply/restore require OS administrator privileges for scoped DNS.
pub fn run_client(
    action: &str,
    config: Option<&ClientConfig>,
    state_dir: &Path,
) -> Result<Value, String> {
    run_client_with_owner(action, config, state_dir, None)
}
/// The installed Unix helper binds this UID; callers cannot select a root
/// journal path or make a third-party Tailscale binary execute as root.
#[cfg(unix)]
pub fn run_client_as_user(
    action: &str,
    config: Option<&ClientConfig>,
    state_dir: &Path,
    owner_uid: u32,
) -> Result<Value, String> {
    if owner_uid == 0 || unsafe { libc::geteuid() } != 0 {
        return Err("Tailscale Smart requires a privileged broker and a non-root owner".into());
    }
    run_client_with_owner(action, config, state_dir, Some(owner_uid))
}
fn run_client_with_owner(
    action: &str,
    config: Option<&ClientConfig>,
    state_dir: &Path,
    owner_uid: Option<u32>,
) -> Result<Value, String> {
    let _lock = if matches!(action, "apply" | "restore") {
        Some(lock_client(state_dir)?)
    } else {
        None
    };
    let binary = TailscaleCli {
        path: executable()?,
        owner_uid,
    };
    let path = state_dir.join(JOURNAL);
    if action == "restore" {
        return restore_client(&binary, &path);
    }
    let journal = load_journal(&path)?;
    let config = config
        .or_else(|| journal.as_ref().map(|j| &j.config))
        .ok_or("Smart config is required before first activation")?;
    let (observation, prefs) = observe(&binary)?;
    let infrastructure =
        super::infrastructure::load_infrastructure().map_err(|error| error.to_string())?;
    let mut plan = client_plan_with_infrastructure(
        config,
        &observation,
        ClientPlatform::current(),
        &infrastructure,
    )?;
    let configuration_matches = journal
        .as_ref()
        .map(|j| same_config(&j.config, config))
        .transpose()?
        .unwrap_or(true);
    if action == "status" || action == "plan" {
        if !configuration_matches {
            plan.ready = false;
            plan.blockers.push(
                "a different Smart configuration is active; restore it before changing the scope"
                    .into(),
            );
        }
        let active = if let Some(j) = journal.as_ref() {
            j.phase == "active"
                && configuration_matches
                && plan.ready
                && observation.accept_routes
                && installed_dns_matches(j)?
        } else {
            false
        };
        return Ok(
            json!({"plan":plan,"active":active,"configured":journal.is_some(),
            "backendState":observation.backend_state,"acceptRoutes":observation.accept_routes,"configurationMatches":configuration_matches}),
        );
    }
    if action != "apply" {
        return Err("expected tailscale smart status, plan, apply or restore".into());
    }
    if !plan.ready {
        return Err(plan.blockers.join("; "));
    }
    if let Some(j) = journal.as_ref() {
        if !configuration_matches || j.self_id != observation.self_id {
            return Err("another Smart configuration is active; restore it first".into());
        }
        if j.phase != "active" {
            return Err("an interrupted Smart transaction exists; restore it first".into());
        }
        if !installed_dns_matches(j)? || !restore_prefs_match(j, &prefs) {
            return Err(
                "active Smart configuration changed; reconcile before repeating apply".into(),
            );
        }
        routes_owned_by_tailscale(&plan, j.platform)?;
        return Ok(json!({"applied":true,"changed":false,"plan":plan}));
    }
    #[cfg(unix)]
    if unsafe { libc::geteuid() } != 0 {
        return Err(
            "Smart apply needs administrator privileges to install scoped DNS resolvers".into(),
        );
    }
    for file in &plan.resolvers {
        if fs::symlink_metadata(&file.path).is_ok() {
            return Err(format!("unowned resolver already exists: {}", file.path));
        }
    }
    if ClientPlatform::current() == ClientPlatform::Windows && !nrpt_read()?.is_empty() {
        return Err("unowned BezVPN Smart NRPT rules already exist".into());
    }
    let mut expected_prefs = prefs.clone();
    expected_prefs["RouteAll"] = Value::Bool(true);
    let mut journal = ClientJournal {
        schema: 1,
        phase: "prepared".into(),
        self_id: observation.self_id,
        platform: ClientPlatform::current(),
        config: config.clone(),
        previous_accept_routes: observation.accept_routes,
        previous_prefs_hash: prefs_hash(&prefs),
        applied_prefs_hash: Some(prefs_hash(&expected_prefs)),
        resolvers: plan.resolvers.clone(),
        nrpt_rules: Vec::new(),
    };
    atomic_json(&path, &journal)?;
    let applied = (|| -> Result<(), String> {
        let current = ts_json(&binary, &["debug", "prefs"])?;
        if prefs_hash(&current) != prefs_hash(&prefs) {
            return Err("Tailscale preferences changed during Smart apply".into());
        }
        if plan.enable_route_acceptance {
            binary.run(&["set", "--accept-routes=true"])?;
        }
        let (now, _) = observe(&binary)?;
        let checked = client_plan_with_infrastructure(
            config,
            &now,
            ClientPlatform::current(),
            &infrastructure,
        )?;
        if !checked.ready || !now.accept_routes || now.self_id != journal.self_id {
            return Err(
                "Smart gateway, identity or route acceptance changed during activation".into(),
            );
        }
        let route_deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match routes_owned_by_tailscale(&plan, journal.platform) {
                Ok(()) => break,
                Err(error) if Instant::now() >= route_deadline => return Err(error),
                Err(_) => thread::sleep(Duration::from_millis(250)),
            }
        }
        for file in &plan.resolvers {
            write_owned(file)?;
        }
        if journal.platform == ClientPlatform::Windows {
            journal.nrpt_rules = nrpt_apply(&plan)?;
        }
        journal.applied_prefs_hash = Some(prefs_hash(&ts_json(&binary, &["debug", "prefs"])?));
        journal.phase = "active".into();
        atomic_json(&path, &journal)?;
        flush_dns(journal.platform);
        Ok(())
    })();
    if let Err(error) = applied {
        return match restore_client(&binary, &path) {
            Ok(_) => Err(format!("{error}; Smart transaction rolled back")),
            Err(rollback) => Err(format!(
                "{error}; rollback needs reconciliation: {rollback}"
            )),
        };
    }
    Ok(json!({"applied":true,"changed":true,"plan":plan}))
}

#[cfg(test)]
mod lifecycle_tests;

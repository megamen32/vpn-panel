//! Selective Smart transport through an existing Tailscale subnet router.
//! The adapter owns only explicit Smart domain resolvers and accept-routes.
//! It never selects an exit node or replaces the OS's default resolver.
use crate::runtime_update::hash_bytes as hex_hash;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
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
fn default_prefixes() -> Vec<String> {
    vec!["203.0.113.1/32".into()]
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ClientConfig {
    pub gateway: String,
    #[serde(default = "default_prefixes")]
    pub prefixes: Vec<String>,
    pub domains: Vec<String>,
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ClientPlatform {
    Macos,
    Windows,
    Linux,
}
impl ClientPlatform {
    fn current() -> Self {
        if cfg!(target_os = "macos") {
            Self::Macos
        } else if cfg!(target_os = "windows") {
            Self::Windows
        } else {
            Self::Linux
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Peer {
    pub id: String,
    pub addresses: Vec<String>,
    pub primary_routes: Vec<String>,
    pub allowed_ips: Vec<String>,
    pub online: bool,
    pub active: bool,
    pub current_address: String,
    pub relay: String,
    pub peer_relay: String,
}
impl Peer {
    pub fn connection_type(&self) -> &str {
        if !self.active {
            "idle"
        } else if !self.current_address.is_empty() {
            "direct"
        } else if !self.peer_relay.is_empty() {
            "peer-relay"
        } else if !self.relay.is_empty() {
            "derp"
        } else {
            "unknown"
        }
    }
}
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Observation {
    pub backend_state: String,
    pub accept_routes: bool,
    pub peers: Vec<Peer>,
    pub self_id: String,
}
fn strings(value: Option<&Value>) -> Vec<String> {
    value
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}
fn string(value: Option<&Value>) -> String {
    value.and_then(Value::as_str).unwrap_or_default().into()
}
impl Observation {
    pub fn from_json(status: &Value, prefs: &Value) -> Result<Self, String> {
        let backend_state = status
            .get("BackendState")
            .and_then(Value::as_str)
            .ok_or("Tailscale status does not contain BackendState")?
            .to_owned();
        let accept_routes = prefs
            .get("RouteAll")
            .and_then(Value::as_bool)
            .ok_or("Tailscale preferences do not contain RouteAll")?;
        let peers = status
            .get("Peer")
            .and_then(Value::as_object)
            .into_iter()
            .flat_map(|m| m.values())
            .map(|p| Peer {
                id: string(p.get("ID")),
                addresses: strings(p.get("TailscaleIPs")),
                primary_routes: strings(p.get("PrimaryRoutes")),
                allowed_ips: strings(p.get("AllowedIPs")),
                online: p.get("Online").and_then(Value::as_bool).unwrap_or(false),
                active: p.get("Active").and_then(Value::as_bool).unwrap_or(false),
                current_address: string(p.get("CurAddr")),
                relay: string(p.get("Relay")),
                peer_relay: string(p.get("PeerRelay")),
            })
            .collect();
        Ok(Self {
            backend_state,
            accept_routes,
            peers,
            self_id: string(status.get("Self").and_then(|s| s.get("ID"))),
        })
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ResolverFile {
    pub path: String,
    pub contents: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientPlan {
    pub ready: bool,
    pub blockers: Vec<String>,
    pub gateway: String,
    pub gateway_id: String,
    pub connection_type: String,
    pub prefixes: Vec<String>,
    pub domains: Vec<String>,
    pub enable_route_acceptance: bool,
    pub resolvers: Vec<ResolverFile>,
    pub nrpt_namespaces: Vec<String>,
    pub scope: String,
}
fn tailnet_ip(value: &str) -> Result<Ipv4Addr, String> {
    let ip: Ipv4Addr = value
        .parse()
        .map_err(|_| "gateway must be a literal Tailscale IPv4 address")?;
    let n = u32::from(ip);
    if n & 0xffc00000 != u32::from(Ipv4Addr::new(100, 64, 0, 0)) {
        return Err("gateway must be in Tailscale 100.64.0.0/10".into());
    }
    Ok(ip)
}
fn normalize_prefixes(prefixes: &[String]) -> Result<Vec<String>, String> {
    if prefixes.is_empty() {
        return Err("at least one Smart synthetic prefix is required".into());
    }
    let mut result = BTreeSet::new();
    for prefix in prefixes {
        if !matches!(prefix.as_str(), "203.0.113.1/32" | "198.18.0.0/15") {
            return Err(format!(
                "unsupported Smart prefix {prefix}; default/LAN routes are never managed"
            ));
        }
        result.insert(prefix.clone());
    }
    Ok(result.into_iter().collect())
}
fn normalize_domains(domains: &[String]) -> Result<Vec<String>, String> {
    if domains.is_empty() || domains.len() > 2048 {
        return Err("between 1 and 2048 explicit Smart domains are required".into());
    }
    let mut result = BTreeSet::new();
    for domain in domains {
        let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        let d = d
            .strip_prefix("domain:")
            .or_else(|| d.strip_prefix("full:"))
            .unwrap_or(&d);
        let d = d.strip_prefix("*.").unwrap_or(d);
        if d.is_empty()
            || d.len() > 253
            || !d.is_ascii()
            || d.split('.').any(|l| {
                l.is_empty()
                    || l.len() > 63
                    || l.starts_with('-')
                    || l.ends_with('-')
                    || !l.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
            })
        {
            return Err(format!("invalid Smart domain {domain:?}"));
        }
        if ["localhost", "local", "lan", "ts.net"]
            .iter()
            .any(|reserved| {
                d == *reserved || d.strip_suffix(reserved).is_some_and(|p| p.ends_with('.'))
            })
        {
            return Err(format!(
                "reserved local/control domain {d} must keep its current DNS owner"
            ));
        }
        result.insert(d.to_owned());
    }
    Ok(result.into_iter().collect())
}
pub fn client_plan_with_infrastructure(
    config: &ClientConfig,
    observation: &Observation,
    platform: ClientPlatform,
    infrastructure: &crate::model::infrastructure::InfrastructureConfig,
) -> Result<ClientPlan, String> {
    let plan = client_plan(config, observation, platform)?;
    for domain in &plan.domains {
        if infrastructure
            .routing
            .protected_control_domains
            .iter()
            .any(|reserved| {
                let reserved = reserved.trim().trim_end_matches('.').to_ascii_lowercase();
                domain == &reserved
                    || domain.ends_with(&format!(".{reserved}"))
                    || reserved.ends_with(&format!(".{domain}"))
            })
        {
            return Err("configured control domain must keep its current DNS owner".into());
        }
    }
    Ok(plan)
}

pub fn client_plan(
    config: &ClientConfig,
    observation: &Observation,
    platform: ClientPlatform,
) -> Result<ClientPlan, String> {
    let gateway = tailnet_ip(&config.gateway)?.to_string();
    let prefixes = normalize_prefixes(&config.prefixes)?;
    let domains = normalize_domains(&config.domains)?;
    let mut blockers = Vec::new();
    if observation.backend_state != "Running" {
        blockers.push(format!(
            "Tailscale is {}; connect the existing authenticated profile first",
            observation.backend_state
        ));
    }
    if observation.self_id.is_empty() {
        blockers.push("Tailscale has no authenticated device identity".into());
    }
    let peer = observation
        .peers
        .iter()
        .find(|p| p.addresses.contains(&gateway));
    if let Some(peer) = peer {
        if !peer.online {
            blockers.push("selected Smart gateway is offline".into());
        }
        for prefix in &prefixes {
            // An exit default in AllowedIPs does not prove a selective route.
            if !peer.primary_routes.contains(prefix) {
                blockers.push(format!(
                    "gateway does not own approved subnet route {prefix}"
                ));
            }
        }
    } else {
        blockers.push("selected gateway is not a visible Tailscale peer".into());
    }
    if platform == ClientPlatform::Linux {
        blockers.push("client DNS lifecycle is supported on macOS and Windows; use the gateway command on Linux".into());
    }
    let resolvers = if platform == ClientPlatform::Macos {
        domains
            .iter()
            .map(|d| ResolverFile {
                path: format!("{RESOLVER_PREFIX}{}", &hex_hash(d.as_bytes())[..20]),
                contents: format!(
                    "# {OWNER}\ndomain {d}\nnameserver {gateway}\nport 53\nsearch_order 101000\n"
                ),
            })
            .collect()
    } else {
        Vec::new()
    };
    let nrpt_namespaces = if platform == ClientPlatform::Windows {
        domains
            .iter()
            .flat_map(|d| [format!(".{d}"), d.clone()])
            .collect()
    } else {
        Vec::new()
    };
    Ok(ClientPlan {
        ready: blockers.is_empty(), blockers, gateway,
        gateway_id: peer.map(|p| p.id.clone()).unwrap_or_default(),
        connection_type: peer.map(|p| p.connection_type().to_owned()).unwrap_or_else(|| "unknown".into()),
        prefixes, domains, enable_route_acceptance: !observation.accept_routes,
        resolvers, nrpt_namespaces,
        scope: "Selected DNS names over approved Smart subnets; TLS TCP/443. Independent DNS and IP literals can bypass DNS steering.".into(),
    })
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GatewayConfig {
    pub gateway: String,
    pub dns_target: String,
    pub tls_target: String,
    #[serde(default = "default_prefixes")]
    pub prefixes: Vec<String>,
}
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GatewayPlan {
    pub advertise_routes: Vec<String>,
    pub nft_rules: String,
}
fn local_target(value: &str) -> Result<SocketAddr, String> {
    let target: SocketAddr = value
        .parse()
        .map_err(|_| "gateway target must be literal IPv4:port")?;
    match target.ip() {
        IpAddr::V4(ip) if (ip.is_private() || ip.is_loopback()) && target.port() != 0 => Ok(target),
        _ => Err("gateway target must be a local/private IPv4 listener with a nonzero port".into()),
    }
}
pub fn gateway_plan(
    config: &GatewayConfig,
    existing_routes: &[String],
) -> Result<GatewayPlan, String> {
    let gateway = tailnet_ip(&config.gateway)?;
    let prefixes = normalize_prefixes(&config.prefixes)?;
    let dns = local_target(&config.dns_target)?;
    let tls = local_target(&config.tls_target)?;
    let mut advertise_routes = existing_routes.to_vec();
    for prefix in &prefixes {
        if !advertise_routes.contains(prefix) {
            advertise_routes.push(prefix.clone());
        }
    }
    let destinations = prefixes.join(", ");
    let nft_rules = format!(
        "table ip bez_tailscale_smart {{\n\
         comment \"{OWNER}\";\n\
         chain prerouting {{\n\
         type nat hook prerouting priority -110; policy accept;\n\
         iifname \"tailscale0\" ip daddr {gateway} udp dport 53 dnat to {dns}\n\
         iifname \"tailscale0\" ip daddr {gateway} tcp dport 53 dnat to {dns}\n\
         iifname \"tailscale0\" ip daddr {{ {destinations} }} tcp dport 443 dnat to {tls}\n\
         }}\n\
         chain forward {{\n\
         type filter hook forward priority -10; policy accept;\n\
         iifname \"tailscale0\" ip daddr {{ {destinations} }} reject\n\
         }}\n\
         }}\n"
    );
    Ok(GatewayPlan {
        advertise_routes,
        nft_rules,
    })
}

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
#[cfg(windows)]
fn powershell_executable() -> Result<PathBuf, String> {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetSystemDirectoryW(buffer: *mut u16, size: u32) -> u32;
    }
    let mut buffer = vec![0u16; 32768];
    let length = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) };
    if length == 0 || length as usize >= buffer.len() {
        return Err("cannot locate the Windows system directory".into());
    }
    Ok(PathBuf::from(
        String::from_utf16(&buffer[..length as usize])
            .map_err(|_| "invalid Windows system directory")?,
    )
    .join(r"WindowsPowerShell\v1.0\powershell.exe"))
}
#[cfg(not(windows))]
fn powershell_executable() -> Result<PathBuf, String> {
    Ok(PathBuf::from("powershell.exe"))
}

/// Initialize only the application's private Windows state directory.
/// Existing untrusted ACLs or junctions are refused, never repaired implicitly.
#[cfg(windows)]
pub fn windows_client_state(create: bool) -> Result<PathBuf, String> {
    let result = powershell(r#"
$ErrorActionPreference='Stop'
$p=[Console]::In.ReadToEnd()|ConvertFrom-Json
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
$principal=[Security.Principal.WindowsPrincipal]::new($identity)
if(-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'An elevated Administrator terminal is required'}
$base=[Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)
$root=Join-Path $base 'BezVPN'
$state=Join-Path $root 'tailscale-smart'
$allowed=@('S-1-5-18','S-1-5-32-544')
foreach($dir in @($root,$state)){
  if(-not (Test-Path -LiteralPath $dir)){
    if(-not $p.create){continue}
    New-Item -ItemType Directory -Path $dir -ErrorAction Stop|Out-Null
    $acl=[Security.AccessControl.DirectorySecurity]::new()
    $acl.SetAccessRuleProtection($true,$false)
    $acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
    foreach($sid in $allowed){
      $rule=[Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($sid),[Security.AccessControl.FileSystemRights]::FullControl,([Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit),[Security.AccessControl.PropagationFlags]::None,[Security.AccessControl.AccessControlType]::Allow)
      $acl.AddAccessRule($rule)
    }
    Set-Acl -LiteralPath $dir -AclObject $acl
  }
  $item=Get-Item -LiteralPath $dir -Force
  if(-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Untrusted Smart state path'}
  $acl=Get-Acl -LiteralPath $dir
  $owner=$acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
  if($owner -notin $allowed -or -not $acl.AreAccessRulesProtected){throw 'Untrusted Smart state owner or inherited ACL'}
  foreach($rule in $acl.Access){
    $sid=$rule.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value
    if($rule.AccessControlType -eq [Security.AccessControl.AccessControlType]::Allow -and $sid -notin $allowed){throw 'Smart state grants access to an unexpected account'}
  }
}
[ordered]@{path=$state;elevated=$true}|ConvertTo-Json -Compress
"#, &json!({"create": create}))
        .map_err(|error| format!("Windows Smart requires an elevated Administrator terminal and a protected ProgramData state directory: {error}"))?;
    let path = PathBuf::from(
        result
            .get("path")
            .and_then(Value::as_str)
            .ok_or("Windows state path unavailable")?,
    );
    if !path.is_absolute() || result.get("elevated") != Some(&Value::Bool(true)) {
        return Err("invalid Windows Smart capability response".into());
    }
    Ok(path)
}

fn powershell(script: &str, data: &Value) -> Result<Value, String> {
    powershell_with_timeout(script, data, COMMAND_TIMEOUT)
}
fn powershell_with_timeout(script: &str, data: &Value, timeout: Duration) -> Result<Value, String> {
    // Windows PowerShell 5 otherwise decodes redirected UTF-8 using the OEM
    // code page, corrupting non-ASCII user and installation paths.
    let script = format!("[Console]::InputEncoding=[Text.UTF8Encoding]::new($false);[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false);{script}");
    let output = capture_with_timeout(
        &powershell_executable()?,
        &["-NoProfile", "-NonInteractive", "-Command", &script],
        Some(
            serde_json::to_string(data)
                .map_err(|e| e.to_string())?
                .as_bytes(),
        ),
        timeout,
    )?;
    if output.trim().is_empty() {
        Ok(Value::Null)
    } else {
        serde_json::from_str(output.trim_start_matches('\u{feff}').trim())
            .map_err(|e| e.to_string())
    }
}
/// Where Windows keeps the rules that programs add. Asking PowerShell for them
/// takes from two to thirty seconds, and every change of the mode asks.
#[cfg(windows)]
const NRPT_RULES: &str = r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig";

fn normalize_nrpt_rules(value: Value) -> Result<Vec<Value>, String> {
    let mut rules = value
        .as_array()
        .cloned()
        .ok_or("NRPT readback must be an array")?;
    for rule in &mut rules {
        let rule = rule.as_object_mut().ok_or("NRPT rule must be an object")?;
        let namespaces = rule
            .get("namespace")
            .and_then(Value::as_array)
            .ok_or("NRPT namespace list must be an array")?;
        if namespaces.iter().any(|name| !name.is_string()) {
            return Err("NRPT namespace entries must be strings".into());
        }
        let servers = rule
            .get("servers")
            .and_then(Value::as_array)
            .ok_or("NRPT server list must be an array")?;
        let servers = servers
            .iter()
            .map(|server| {
                // Windows PowerShell can serialize NameServers as IPAddress
                // objects. Preserve every entry and fail closed on bad data.
                let address = server
                    .as_str()
                    .or_else(|| server.get("IPAddressToString").and_then(Value::as_str))
                    .ok_or("NRPT server must be an IP string or IPAddress object")?;
                let address = address
                    .parse::<IpAddr>()
                    .map_err(|_| "NRPT server is not a valid IP address".to_owned())?;
                Ok(Value::String(address.to_string()))
            })
            .collect::<Result<Vec<_>, String>>()?;
        rule.insert("servers".into(), Value::Array(servers));
    }
    rules.sort_by_key(|r| {
        r.get("name")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    });
    Ok(rules)
}

/// One rule as the registry has it, nothing when somebody else added it.
#[cfg(any(windows, test))]
fn nrpt_rule_of(name: &str, comment: &[String], names: &[String], servers: &str) -> Option<Value> {
    (comment == [OWNER]).then(|| {
        json!({"name":name,"namespace":names,"comment":OWNER,
            "servers":servers.split([';', ',', ' ']).filter(|server| !server.is_empty()).collect::<Vec<_>>()})
    })
}
#[cfg(windows)]
fn nrpt_read() -> Result<Vec<Value>, String> {
    let Some(rules) = super::windows_registry::machine(NRPT_RULES)? else {
        return Ok(Vec::new());
    };
    let ours = rules
        .children()?
        .into_iter()
        .map(|name| {
            // Another program may remove its rule at any moment.
            let Some(rule) = rules.child(&name)? else {
                return Ok(None);
            };
            Ok(nrpt_rule_of(
                &name,
                &rule.texts("Comment")?,
                &rule.texts("Name")?,
                &rule.texts("GenericDNSServers")?.join(";"),
            ))
        })
        .filter_map(Result::transpose)
        .collect::<Result<Vec<_>, String>>()?;
    normalize_nrpt_rules(Value::Array(ours))
}
#[cfg(not(windows))]
fn nrpt_read() -> Result<Vec<Value>, String> {
    Err("the rules of names exist only on Windows".into())
}
fn nrpt_apply(plan: &ClientPlan) -> Result<Vec<Value>, String> {
    powershell_with_timeout("$ErrorActionPreference='Stop'; $p=[Console]::In.ReadToEnd()|ConvertFrom-Json; foreach($n in $p.namespaces){ Add-DnsClientNrptRule -Namespace $n -NameServers $p.gateway -Comment $p.owner -ErrorAction Stop | Out-Null }; Clear-DnsClientCache",
        &json!({"owner":OWNER,"namespaces":plan.nrpt_namespaces,"gateway":plan.gateway}), NRPT_MUTATION_TIMEOUT)?;
    nrpt_read()
}
fn nrpt_remove(rules: &[Value]) -> Result<(), String> {
    powershell_with_timeout("$ErrorActionPreference='Stop'; $p=[Console]::In.ReadToEnd()|ConvertFrom-Json; foreach($n in $p.names){ $r=Get-DnsClientNrptRule -Name $n -ErrorAction SilentlyContinue; if($r -and $r.Comment -eq $p.owner){Remove-DnsClientNrptRule -Name $n -Force -ErrorAction Stop} }; Clear-DnsClientCache",
        &json!({"owner":OWNER,"names":rules.iter().filter_map(|v|v.get("name").and_then(Value::as_str)).collect::<Vec<_>>()}), NRPT_MUTATION_TIMEOUT)?;
    Ok(())
}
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
fn nrpt_rule_allowed(rule: &Value, plan: &ClientPlan) -> bool {
    let names = strings(rule.get("namespace"));
    let servers = strings(rule.get("servers"));
    rule.get("comment").and_then(Value::as_str) == Some(OWNER)
        && !names.is_empty()
        && names.iter().all(|n| plan.nrpt_namespaces.contains(n))
        && servers == vec![plan.gateway.clone()]
        && rule
            .get("name")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty())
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
// A tiny read-only checkpoint exposes only whether privileged recovery is
// pending. The authoritative journal remains protected to Administrators/SYSTEM.
#[cfg(windows)]
fn windows_observation_directory(create: bool) -> Result<PathBuf, String> {
    // Every change of the mode asks this, and almost nobody has the folder.
    // Starting PowerShell only to learn that takes from two to twenty seconds.
    let place = super::windows_service::program_data()?.join("BezVPN-observation");
    if !create
        && matches!(fs::symlink_metadata(&place), Err(error) if error.kind() == std::io::ErrorKind::NotFound)
    {
        return Ok(place);
    }
    let result = powershell(
        r#"
$ErrorActionPreference='Stop'
$p=[Console]::In.ReadToEnd()|ConvertFrom-Json
$base=[Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)
$dir=Join-Path $base 'BezVPN-observation'
if(-not (Test-Path -LiteralPath $dir)){
  if(-not $p.create){[ordered]@{path=$dir}|ConvertTo-Json -Compress; exit}
  $principal=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
  if(-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Administrator permission is required'}
  $acl=[Security.AccessControl.DirectorySecurity]::new()
  $acl.SetAccessRuleProtection($true,$false)
  $acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
  foreach($sid in @('S-1-5-18','S-1-5-32-544','S-1-5-32-545')){
    $rights=if($sid -eq 'S-1-5-32-545'){[Security.AccessControl.FileSystemRights]::ReadAndExecute}else{[Security.AccessControl.FileSystemRights]::FullControl}
    $rule=[Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($sid),$rights,([Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit),[Security.AccessControl.PropagationFlags]::None,[Security.AccessControl.AccessControlType]::Allow)
    $acl.AddAccessRule($rule)
  }
  [IO.Directory]::CreateDirectory($dir,$acl)|Out-Null
}
$item=Get-Item -LiteralPath $dir -Force
if(-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Untrusted Smart observation path'}
$items=@($dir)
$status=Join-Path $dir 'tailscale-smart.json'
if(Test-Path -LiteralPath $status){$items+=@($status)}
foreach($path in $items){
  if((Get-Item -LiteralPath $path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Untrusted Smart observation link'}
  $acl=Get-Acl -LiteralPath $path
  if($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin @('S-1-5-18','S-1-5-32-544') -or -not $acl.AreAccessRulesProtected){throw 'Untrusted Smart observation owner'}
  foreach($rule in $acl.Access){
    if($rule.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow){continue}
    $sid=$rule.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value
    if($sid -in @('S-1-5-18','S-1-5-32-544')){continue}
    if($sid -ne 'S-1-5-32-545' -or (([int]$rule.FileSystemRights -band -bnot [int]([Security.AccessControl.FileSystemRights]::ReadAndExecute -bor [Security.AccessControl.FileSystemRights]::Synchronize)) -ne 0)){throw 'Smart observation is writable by another account'}
  }
}
[ordered]@{path=$dir}|ConvertTo-Json -Compress
"#,
        &json!({"create":create}),
    )?;
    let path = PathBuf::from(
        result["path"]
            .as_str()
            .ok_or("Smart observation directory missing")?,
    );
    if !path.is_absolute() {
        return Err("invalid Smart observation path".into());
    }
    Ok(path)
}
#[cfg(windows)]
pub fn windows_smart_checkpoint(configured: bool, phase: &str) -> Result<(), String> {
    if !matches!(phase, "changing" | "active" | "off") {
        return Err("invalid Smart checkpoint phase".into());
    }
    let directory = windows_observation_directory(true)?;
    powershell(
        r#"
$ErrorActionPreference='Stop'
$p=[Console]::In.ReadToEnd()|ConvertFrom-Json
$security=[Security.AccessControl.FileSecurity]::new()
$security.SetAccessRuleProtection($true,$false)
$security.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
foreach($sid in @('S-1-5-18','S-1-5-32-544','S-1-5-32-545')){
  $rights=if($sid -eq 'S-1-5-32-545'){[Security.AccessControl.FileSystemRights]::Read}else{[Security.AccessControl.FileSystemRights]::FullControl}
  $security.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($sid),$rights,[Security.AccessControl.AccessControlType]::Allow))
}
$target=Join-Path $p.directory 'tailscale-smart.json'
$temp=Join-Path $p.directory ('.checkpoint-'+[Guid]::NewGuid().ToString('N')+'.json')
$bytes=[Text.Encoding]::UTF8.GetBytes(([ordered]@{schema='bez.tailscale-smart.observation.v1';configured=[bool]$p.configured;phase=$p.phase}|ConvertTo-Json -Compress))
try{
  $file=[IO.FileStream]::new($temp,[IO.FileMode]::CreateNew,[Security.AccessControl.FileSystemRights]::Write,[IO.FileShare]::None,4096,[IO.FileOptions]::WriteThrough,$security)
  try{$file.Write($bytes,0,$bytes.Length);$file.Flush($true)}finally{$file.Dispose()}
  if(Test-Path -LiteralPath $target){[IO.File]::Replace($temp,$target,[System.Management.Automation.Language.NullString]::Value)}else{[IO.File]::Move($temp,$target)}
}finally{if(Test-Path -LiteralPath $temp){Remove-Item -LiteralPath $temp -Force}}
"#,
        &json!({"directory":directory,"configured":configured,"phase":phase}),
    )?;
    Ok(())
}
#[cfg(windows)]
fn windows_smart_checkpoint_read() -> Result<(bool, bool), String> {
    let directory = windows_observation_directory(false)?;
    let path = directory.join("tailscale-smart.json");
    match fs::symlink_metadata(&path) {
        Ok(meta) => {
            use std::os::windows::fs::MetadataExt;
            if !meta.is_file() || meta.file_attributes() & 0x400 != 0 || meta.len() > 4096 {
                return Err("unsafe Smart observation file".into());
            }
            let value: Value = serde_json::from_slice(&fs::read(path).map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?;
            if value["schema"] != "bez.tailscale-smart.observation.v1"
                || !value["configured"].is_boolean()
                || !matches!(value["phase"].as_str(), Some("changing" | "active" | "off"))
                || (value["configured"] == false) != (value["phase"] == "off")
            {
                return Err("invalid Smart observation".into());
            }
            Ok((value["configured"] == true, value["phase"] == "changing"))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let legacy = directory
                .parent()
                .ok_or("Smart observation parent missing")?
                .join("BezVPN/tailscale-smart");
            // Old protected journals require one explicit elevated reconcile;
            // an access error must not be interpreted as positive absence.
            let legacy = match fs::symlink_metadata(legacy) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
                _ => true,
            };
            Ok((legacy, legacy))
        }
        Err(error) => Err(error.to_string()),
    }
}
#[cfg(any(windows, test))]
fn nrpt_scope_matches(rules: &[Value], plan: &ClientPlan) -> bool {
    !rules.is_empty()
        && rules.iter().all(|rule| nrpt_rule_allowed(rule, plan))
        && rules
            .iter()
            .flat_map(|rule| strings(rule.get("namespace")))
            .collect::<BTreeSet<_>>()
            == plan
                .nrpt_namespaces
                .iter()
                .cloned()
                .collect::<BTreeSet<_>>()
}
/// A dashboard read never requests elevation and never opens the privileged
/// journal. Live NRPT, Tailscale identity, and routes prove the active scope.
#[cfg(windows)]
pub fn observe_windows_client(
    action: &str,
    config: Option<&ClientConfig>,
) -> Result<Value, String> {
    if !matches!(action, "status" | "plan") {
        return Err("Windows observation is read-only".into());
    }
    let rules = nrpt_read()?;
    let (checkpoint, pending) = windows_smart_checkpoint_read()?;
    let configured = checkpoint || !rules.is_empty();
    let Some(config) = config else {
        return Ok(
            json!({"configured":configured,"active":false,"pending":pending,"capability":"configuration-required"}),
        );
    };
    let binary = TailscaleCli {
        path: executable()?,
        owner_uid: None,
    };
    let (observation, _) = observe(&binary)?;
    let mut plan = client_plan(config, &observation, ClientPlatform::Windows)?;
    let matches = nrpt_scope_matches(&rules, &plan);
    if pending {
        plan.ready = false;
        plan.blockers
            .push("a privileged Smart transaction needs explicit restore/reconciliation".into());
    }
    if !rules.is_empty() && !matches {
        plan.ready = false;
        plan.blockers
            .push("a different Smart DNS scope is installed; restore it first".into());
    }
    let active = configured
        && !pending
        && matches
        && plan.ready
        && observation.accept_routes
        && routes_owned_by_tailscale(&plan, ClientPlatform::Windows).is_ok();
    Ok(
        json!({"plan":plan,"active":active,"configured":configured,"pending":pending,"backendState":observation.backend_state,"acceptRoutes":observation.accept_routes,"configurationMatches":!configured||matches}),
    )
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
        return Err("unowned Bez Smart NRPT rules already exist".into());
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
mod lifecycle_tests {
    use super::*;

    fn nrpt_fixture_plan(gateway: &str) -> ClientPlan {
        ClientPlan {
            ready: false,
            blockers: vec![],
            gateway: gateway.into(),
            gateway_id: String::new(),
            connection_type: "isolated-nrpt-regression".into(),
            prefixes: vec![],
            domains: vec!["bez-nrpt-regression.invalid".into()],
            enable_route_acceptance: false,
            resolvers: vec![],
            nrpt_namespaces: vec![
                "bez-nrpt-regression.invalid".into(),
                ".bez-nrpt-regression.invalid".into(),
            ],
            scope: "isolated NRPT regression".into(),
        }
    }

    fn serialized_ipaddress_rules() -> Value {
        // IPAddress object fields were observed in native Windows F run
        // 48397887559. Rule IDs and namespaces are deterministic fixtures.
        serde_json::from_str(include_str!("../../tests/fixtures/nrpt-ipaddress.json")).unwrap()
    }

    #[test]
    fn a_rule_of_the_registry_is_ours_only_by_its_comment() {
        let names = [".example.com".to_owned()];
        let rule = nrpt_rule_of("{1}", &[OWNER.into()], &names, "100.64.0.10;fd7a::1").unwrap();
        assert_eq!(
            normalize_nrpt_rules(json!([rule])).unwrap(),
            [
                json!({"name":"{1}","namespace":[".example.com"],"servers":["100.64.0.10","fd7a::1"],"comment":OWNER})
            ]
        );
        for comment in [vec![], vec!["Tailscale".to_owned()]] {
            assert!(nrpt_rule_of("{2}", &comment, &names, "100.64.0.10").is_none());
        }
    }

    #[test]
    fn nrpt_readback_normalizes_real_ipaddress_objects() {
        let rules = normalize_nrpt_rules(serialized_ipaddress_rules()).unwrap();
        assert_eq!(rules.len(), 2);
        for rule in &rules {
            assert_eq!(rule["servers"], json!(["127.0.0.1"]));
        }
        assert!(nrpt_scope_matches(&rules, &nrpt_fixture_plan("127.0.0.1")));
    }

    #[test]
    fn nrpt_readback_canonicalizes_strings_and_legacy_journal_objects() {
        let objects = normalize_nrpt_rules(serialized_ipaddress_rules()).unwrap();
        let mut strings = serialized_ipaddress_rules();
        for rule in strings.as_array_mut().unwrap() {
            rule["servers"] = json!(["127.0.0.1"]);
        }
        // The same strict conversion runs when loading a saved journal, so
        // representation changes do not weaken whole-rule equality.
        assert_eq!(objects, normalize_nrpt_rules(strings).unwrap());
        let mut ipv6 = serialized_ipaddress_rules();
        ipv6[0]["servers"] = json!(["2001:0db8:0:0:0:0:0:1"]);
        ipv6[1]["servers"] = json!([{"IPAddressToString":"2001:db8::1"}]);
        let ipv6 = normalize_nrpt_rules(ipv6).unwrap();
        assert!(ipv6
            .iter()
            .all(|rule| rule["servers"] == json!(["2001:db8::1"])));
        assert!(nrpt_scope_matches(&ipv6, &nrpt_fixture_plan("2001:db8::1")));
    }

    #[test]
    fn nrpt_readback_rejects_malformed_and_mixed_server_entries() {
        for malformed in [
            Value::Null,
            json!(42),
            json!({}),
            json!({"IPAddressToString":false}),
            json!({"IPAddressToString":"not-an-ip"}),
            json!("not-an-ip"),
        ] {
            let mut rules = serialized_ipaddress_rules();
            rules[0]["servers"] = json!(["127.0.0.1", malformed]);
            assert!(normalize_nrpt_rules(rules).is_err());
        }
        for invalid in [Value::Null, json!({}), json!([null])] {
            assert!(normalize_nrpt_rules(invalid).is_err());
        }
        let mut missing = serialized_ipaddress_rules();
        missing[0].as_object_mut().unwrap().remove("servers");
        assert!(normalize_nrpt_rules(missing).is_err());
        for namespace in [
            json!("bez-nrpt-regression.invalid"),
            json!(["bez-nrpt-regression.invalid", null]),
        ] {
            let mut rules = serialized_ipaddress_rules();
            rules[0]["namespace"] = namespace;
            assert!(normalize_nrpt_rules(rules).is_err());
        }
    }

    #[test]
    fn nrpt_normalized_readback_still_rejects_foreign_or_changed_scope() {
        let plan = nrpt_fixture_plan("127.0.0.1");
        for (field, value) in [
            ("comment", json!("another owner")),
            ("namespace", json!(["unrelated.invalid"])),
            (
                "namespace",
                json!(["bez-nrpt-regression.invalid", ".unrelated.invalid"]),
            ),
            ("servers", json!([{"IPAddressToString":"100.64.77.10"}])),
            ("servers", json!(["127.0.0.1", "100.64.77.10"])),
            ("name", json!("")),
        ] {
            let mut rules = serialized_ipaddress_rules();
            rules[0][field] = value;
            assert!(!nrpt_scope_matches(
                &normalize_nrpt_rules(rules).unwrap(),
                &plan
            ));
        }
        let mut incomplete = serialized_ipaddress_rules();
        incomplete.as_array_mut().unwrap().pop();
        assert!(!nrpt_scope_matches(
            &normalize_nrpt_rules(incomplete).unwrap(),
            &plan
        ));
    }

    #[test]
    fn nrpt_normalization_keeps_the_existing_gateway_allowlist() {
        let observation = Observation {
            backend_state: String::new(),
            accept_routes: false,
            peers: vec![],
            self_id: String::new(),
        };
        let mut config = ClientConfig {
            gateway: "100.64.77.10".into(),
            prefixes: vec!["203.0.113.1/32".into()],
            domains: vec!["bez-nrpt-regression.invalid".into()],
        };
        let plan = client_plan(&config, &observation, ClientPlatform::Windows).unwrap();
        assert_eq!(plan.gateway, "100.64.77.10");
        let mut raw = serialized_ipaddress_rules();
        for rule in raw.as_array_mut().unwrap() {
            rule["servers"] = json!([{"IPAddressToString":"100.64.77.10"}]);
        }
        assert!(nrpt_scope_matches(
            &normalize_nrpt_rules(raw).unwrap(),
            &plan
        ));
        for rejected in [
            "fd7a:115c:a1e0::1",
            "127.0.0.1",
            "192.168.1.1",
            "100.064.0.1",
        ] {
            config.gateway = rejected.into();
            assert!(client_plan(&config, &observation, ClientPlatform::Windows).is_err());
        }
    }

    #[cfg(unix)]
    #[test]
    fn nrpt_read_capture_deadline_kills_and_reaps_the_child() {
        let program = Path::new("/bin/sleep");
        let child = Command::new(program)
            .arg("5")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let pid = child.id() as libc::pid_t;
        let started = Instant::now();
        let result = capture_child(child, program, &["5"], None, Duration::from_millis(300));
        let elapsed = started.elapsed();
        assert!(result.unwrap_err().contains("command timed out"));
        assert!(
            elapsed < Duration::from_secs(3),
            "read deadline was not bounded: {elapsed:?}"
        );
        assert_eq!(
            unsafe { libc::kill(pid, 0) },
            -1,
            "timed-out child is still alive"
        );
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::ESRCH)
        );
        let mut status = 0;
        assert_eq!(
            unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) },
            -1
        );
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::ECHILD)
        );
    }

    #[cfg(windows)]
    fn nrpt_stage<T>(
        stage: &str,
        operation: impl FnOnce() -> Result<T, String>,
    ) -> Result<T, String> {
        let started = Instant::now();
        let result = operation();
        eprintln!(
            "{}",
            json!({"schema":"bez.windows.nrpt.stage.v1","stage":stage,"elapsedMs":started.elapsed().as_millis(),"ok":result.is_ok(),"mutationDeadlineMs":NRPT_MUTATION_TIMEOUT.as_millis()})
        );
        result
    }

    #[cfg(windows)]
    fn verify_native_legacy_nrpt_journal_load() -> Result<(), String> {
        let mut rules = serialized_ipaddress_rules().as_array().unwrap().clone();
        for rule in &mut rules {
            rule["servers"][0]["IPAddressToString"] = json!("100.64.77.10");
            rule["servers"][0]["Address"] = json!(u32::from_le_bytes([100, 109, 149, 33]));
        }
        let journal = ClientJournal {
            schema: 1,
            phase: "active".into(),
            self_id: "isolated-journal-fixture".into(),
            platform: ClientPlatform::Windows,
            config: ClientConfig {
                gateway: "100.64.77.10".into(),
                prefixes: vec!["203.0.113.1/32".into()],
                domains: vec!["bez-nrpt-regression.invalid".into()],
            },
            previous_accept_routes: false,
            previous_prefs_hash: "fixture-before".into(),
            applied_prefs_hash: Some("fixture-after".into()),
            resolvers: vec![],
            nrpt_rules: rules,
        };
        let path = std::env::temp_dir().join(format!(
            "bez-nrpt-journal-{}-{}.json",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(|e| e.to_string())?;
        struct OwnedJournal(PathBuf);
        impl Drop for OwnedJournal {
            fn drop(&mut self) {
                let _ = fs::remove_file(&self.0);
            }
        }
        let _cleanup = OwnedJournal(path.clone());
        let original = serde_json::to_vec(&journal).map_err(|e| e.to_string())?;
        file.write_all(&original).map_err(|e| e.to_string())?;
        drop(file);
        let loaded = load_journal(&path)?.ok_or("fixture journal disappeared")?;
        let expected = normalize_nrpt_rules(Value::Array(journal.nrpt_rules.clone()))?;
        if loaded.nrpt_rules != expected || fs::read(&path).map_err(|e| e.to_string())? != original
        {
            return Err("legacy journal normalization changed its file or rule identity".into());
        }
        for (field, forged) in [
            ("comment", json!("another owner")),
            ("namespace", json!(["unrelated.invalid"])),
            ("servers", json!([{"IPAddressToString":"100.109.149.34"}])),
            ("servers", json!(["100.64.77.10", null])),
        ] {
            let mut invalid = serde_json::to_value(&journal).map_err(|e| e.to_string())?;
            invalid["nrptRules"][0][field] = forged;
            let bytes = serde_json::to_vec(&invalid).map_err(|e| e.to_string())?;
            fs::write(&path, &bytes).map_err(|e| e.to_string())?;
            if load_journal(&path).is_ok() || fs::read(&path).map_err(|e| e.to_string())? != bytes {
                return Err(
                    "forged legacy NRPT journal was accepted or changed during read".into(),
                );
            }
        }
        Ok(())
    }

    /// Real Windows NRPT effects only. This deliberately does not fabricate a
    /// Tailscale peer, approved route, or claim the full Smart transaction passed.
    #[cfg(windows)]
    #[test]
    #[ignore = "changes DNS policy on an isolated elevated Windows runner"]
    fn windows_nrpt_real_apply_readback_and_restore() {
        assert_eq!(
            std::env::var("BEZ_WINDOWS_NRPT_ACCEPTANCE").as_deref(),
            Ok("1"),
            "native NRPT acceptance requires explicit isolated-runner opt-in"
        );
        assert!(
            nrpt_stage("initial-read", nrpt_read)
                .expect("read existing Bez NRPT rules")
                .is_empty(),
            "an existing Bez Smart deployment must not be used as a fixture"
        );
        let all_rules = || {
            powershell_with_timeout(
                "$ErrorActionPreference='Stop'; $r=@(Get-DnsClientNrptRule | Sort-Object Name | ForEach-Object {[ordered]@{name=$_.Name;namespace=@($_.Namespace);servers=@($_.NameServers);comment=$_.Comment}}); ConvertTo-Json -InputObject $r -Depth 5 -Compress",
                &json!({}),
                NRPT_MUTATION_TIMEOUT,
            )
        };
        nrpt_stage(
            "legacy-journal-load",
            verify_native_legacy_nrpt_journal_load,
        )
        .expect("verify legacy journal read-only normalization and scope rejection");
        let previous =
            nrpt_stage("snapshot-all-rules", all_rules).expect("snapshot existing NRPT policy");
        let unique = format!(
            "bez-nrpt-{}-{}.invalid",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let plan = ClientPlan {
            ready: false, // Only the leaf DNS effect is under test.
            blockers: vec![],
            gateway: "127.0.0.1".into(),
            gateway_id: String::new(),
            connection_type: "isolated-nrpt-effect".into(),
            prefixes: vec![],
            domains: vec![unique.clone()],
            enable_route_acceptance: false,
            resolvers: vec![],
            nrpt_namespaces: vec![unique.clone(), format!(".{unique}")],
            scope: "isolated OS adapter acceptance".into(),
        };
        struct Cleanup(ClientPlan);
        impl Cleanup {
            fn restore(&self) -> Result<(), String> {
                let rules = nrpt_read()?
                    .into_iter()
                    .filter(|rule| nrpt_rule_allowed(rule, &self.0))
                    .collect::<Vec<_>>();
                nrpt_remove(&rules)
            }
        }
        impl Drop for Cleanup {
            fn drop(&mut self) {
                if let Err(error) = self.restore() {
                    eprintln!("native NRPT fixture cleanup requires attention: {error}");
                }
            }
        }
        let cleanup = Cleanup(plan.clone());
        let applied = (|| -> Result<(), String> {
            let created = nrpt_stage("apply-and-readback", || nrpt_apply(&plan))?;
            if created.len() != 2 || !nrpt_scope_matches(&created, &plan) {
                return Err("native NRPT readback omitted the exact or suffix scope".into());
            }
            if nrpt_stage("verify-readback", nrpt_read)? != created {
                return Err("native NRPT readback changed after activation".into());
            }
            Ok(())
        })();
        let restored = nrpt_stage("restore-fixture", || cleanup.restore());
        let current = nrpt_stage("restored-all-rules", all_rules);
        assert!(restored.is_ok(), "native NRPT cleanup failed: {restored:?}");
        assert_eq!(
            current.expect("read restored NRPT policy"),
            previous,
            "native NRPT acceptance changed unrelated DNS policy"
        );
        assert!(
            applied.is_ok(),
            "native NRPT acceptance failed: {applied:?}"
        );
        eprintln!(
            "{}",
            json!({"schema":"bez.windows.nrpt.acceptance.v1","appliedExactAndSuffix":true,"readbackVerified":true,"restored":true,"unrelatedRulesPreserved":true,"tailscaleTransportVerified":false})
        );
    }
    #[test]
    fn windows_readonly_scope_requires_every_exact_and_suffix_namespace() {
        let config = ClientConfig {
            gateway: "100.64.77.10".into(),
            prefixes: vec!["203.0.113.1/32".into()],
            domains: vec!["claude.ai".into()],
        };
        let observation = Observation {
            backend_state: "Unknown".into(),
            accept_routes: false,
            peers: vec![],
            self_id: String::new(),
        };
        let plan = client_plan(&config, &observation, ClientPlatform::Windows).unwrap();
        let rule = |namespace: Vec<&str>, gateway: &str| json!({"namespace":namespace,"servers":[gateway],"comment":OWNER,"name":"owned"});
        assert!(!nrpt_scope_matches(&[], &plan));
        assert!(!nrpt_scope_matches(
            &[rule(vec!["claude.ai"], "100.64.77.10")],
            &plan
        ));
        assert!(nrpt_scope_matches(
            &[rule(vec!["claude.ai", ".claude.ai"], "100.64.77.10")],
            &plan
        ));
        assert!(!nrpt_scope_matches(
            &[rule(vec!["claude.ai", ".claude.ai"], "100.1.1.1")],
            &plan
        ));
        assert!(!nrpt_scope_matches(
            &[rule(
                vec!["claude.ai", ".claude.ai", ".example.org"],
                "100.64.77.10"
            )],
            &plan
        ));
    }
    #[test]
    fn requested_scope_must_match_the_active_journal_after_normalization() {
        let config = ClientConfig {
            gateway: "100.64.77.10".into(),
            prefixes: vec!["203.0.113.1/32".into(), "198.18.0.0/15".into()],
            domains: vec!["claude.ai".into(), "anthropic.com".into()],
        };
        let mut normalized = config.clone();
        normalized.prefixes.reverse();
        normalized.domains = vec!["*.ANTHROPIC.COM.".into(), "domain:claude.ai".into()];
        assert!(same_config(&config, &normalized).unwrap());
        normalized.domains.push("example.org".into());
        assert!(!same_config(&config, &normalized).unwrap());
    }

    #[test]
    fn default_tailscale_exit_interface_does_not_prove_a_smart_subnet_route() {
        let default = "destination: default\nmask: default\ninterface: utun5\n";
        assert!(!macos_route_matches_prefix(default, "203.0.113.1/32"));
        assert!(!macos_route_matches_prefix(default, "198.18.0.0/15"));
        assert!(macos_route_matches_prefix(
            "destination: 203.0.113.1\ninterface: utun5\n",
            "203.0.113.1/32"
        ));
        assert!(macos_route_matches_prefix(
            "destination: 198.18.0.0\nmask: 255.254.0.0\ninterface: utun5\n",
            "198.18.0.0/15"
        ));
        assert!(!macos_route_matches_prefix(
            "destination: 198.18.0.0\nmask: 255.255.0.0\ninterface: utun5\n",
            "198.18.0.0/15"
        ));
    }

    fn macos_route_plan() -> ClientPlan {
        ClientPlan {
            ready: true,
            blockers: vec![],
            gateway: "100.64.77.10".into(),
            gateway_id: "gateway".into(),
            connection_type: "direct".into(),
            prefixes: vec!["198.18.0.0/15".into(), "203.0.113.1/32".into()],
            domains: vec![],
            enable_route_acceptance: false,
            resolvers: vec![],
            nrpt_namespaces: vec![],
            scope: String::new(),
        }
    }

    #[test]
    fn macos_network_address_lookup_does_not_hide_an_installed_smart_subnet() {
        // Observed on macOS with Tailscale: route get of the network address
        // selects the default route, while a host lookup proves the exact /15.
        let result = macos_routes_owned_by_tailscale(&macos_route_plan(), |address| {
            Ok(match address {
                "100.64.77.10" => "destination: 100.64.0.0\nmask: 255.192.0.0\ninterface: utun5\n",
                "198.18.0.0" => {
                    "destination: default\nmask: default\ngateway: 10.77.0.10\ninterface: en0\n"
                }
                "198.18.0.1" => "destination: 198.18.0.0\nmask: 255.254.0.0\ninterface: utun5\n",
                "203.0.113.1" => {
                    "destination: 203.0.113.1\nmask: 255.255.255.255\ninterface: utun5\n"
                }
                _ => return Err(format!("unexpected route lookup: {address}")),
            }
            .into())
        });
        assert!(result.is_ok(), "{result:?}");
    }

    #[test]
    fn macos_host_probe_keeps_exact_subnet_and_interface_ownership_checks() {
        for rejected in [
            "destination: default\nmask: default\ninterface: utun5\n",
            "destination: 198.18.0.0\nmask: 255.254.0.0\ninterface: utun4\n",
            "destination: 198.18.0.0\nmask: 255.255.0.0\ninterface: utun5\n",
            "destination: 198.18.0.1\ninterface: utun5\n",
        ] {
            let result = macos_routes_owned_by_tailscale(&macos_route_plan(), |address| {
                Ok(match address {
                    "100.64.77.10" => {
                        "destination: 100.64.0.0\nmask: 255.192.0.0\ninterface: utun5\n"
                    }
                    "198.18.0.0" | "198.18.0.1" => rejected,
                    "203.0.113.1" => "destination: 203.0.113.1\ninterface: utun5\n",
                    _ => return Err(format!("unexpected route lookup: {address}")),
                }
                .into())
            });
            assert!(
                result.is_err(),
                "accepted foreign/default route: {rejected}"
            );
        }
    }

    #[test]
    fn external_exit_changes_survive_owned_route_acceptance_restore() {
        let before = json!({"RouteAll":false,"WantRunning":true,"ExitNodeID":"old-exit","ExitNodeIP":"",
            "CorpDNS":true,"ControlURL":"https://controlplane.tailscale.com","ShieldsUp":false});
        let mut applied = before.clone();
        applied["RouteAll"] = json!(true);
        let mut current = applied.clone();
        current["ExitNodeID"] = json!("new-exit");
        current["CorpDNS"] = json!(false);
        current["ShieldsUp"] = json!(true);
        let journal = ClientJournal {
            schema: 1,
            phase: "active".into(),
            self_id: "self".into(),
            platform: ClientPlatform::current(),
            config: ClientConfig {
                gateway: "100.64.77.10".into(),
                prefixes: default_prefixes(),
                domains: vec!["claude.ai".into()],
            },
            previous_accept_routes: false,
            previous_prefs_hash: prefs_hash(&before),
            applied_prefs_hash: Some(prefs_hash(&applied)),
            resolvers: vec![],
            nrpt_rules: vec![],
        };
        let expected = restored_preferences(&journal, &current).unwrap();
        assert_eq!(expected["RouteAll"], false);
        assert_eq!(expected["ExitNodeID"], "new-exit");
        assert_eq!(expected["CorpDNS"], false);
        assert_eq!(expected["ShieldsUp"], true);
        let mut foreign = current;
        foreign["RouteAll"] = json!(false);
        assert!(restored_preferences(&journal, &foreign).is_err());
    }

    #[test]
    fn rejects_forged_resolver_paths_in_a_journal() {
        let journal = ClientJournal {
            schema: 1,
            phase: "active".into(),
            self_id: "self".into(),
            platform: ClientPlatform::current(),
            config: ClientConfig {
                gateway: "100.64.77.10".into(),
                prefixes: default_prefixes(),
                domains: vec!["claude.ai".into()],
            },
            previous_accept_routes: false,
            previous_prefs_hash: String::new(),
            applied_prefs_hash: None,
            nrpt_rules: Vec::new(),
            resolvers: vec![ResolverFile {
                path: "/etc/resolver/bez-tailscale-../../hosts".into(),
                contents: format!("# {OWNER}\n"),
            }],
        };
        assert!(validate_journal(&journal).is_err());
    }
    #[test]
    fn idle_peer_does_not_claim_derp_traffic() {
        let mut peer = Peer {
            id: "p".into(),
            addresses: vec![],
            primary_routes: vec![],
            allowed_ips: vec![],
            online: true,
            active: false,
            current_address: "".into(),
            relay: "fra".into(),
            peer_relay: "".into(),
        };
        assert_eq!(peer.connection_type(), "idle");
        peer.active = true;
        assert_eq!(peer.connection_type(), "derp");
    }
}

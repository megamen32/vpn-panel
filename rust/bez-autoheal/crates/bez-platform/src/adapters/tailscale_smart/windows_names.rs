//! The names that Windows asks a server of its own for (NRPT), and the notes
//! that an ordinary program may read about them.
use super::*;

#[cfg(windows)]
pub(super) fn powershell_executable() -> Result<PathBuf, String> {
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
pub(super) fn powershell_executable() -> Result<PathBuf, String> {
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

pub(super) fn powershell(script: &str, data: &Value) -> Result<Value, String> {
    powershell_with_timeout(script, data, COMMAND_TIMEOUT)
}
pub(super) fn powershell_with_timeout(
    script: &str,
    data: &Value,
    timeout: Duration,
) -> Result<Value, String> {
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
pub(super) const NRPT_RULES: &str =
    r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig";

pub(super) fn normalize_nrpt_rules(value: Value) -> Result<Vec<Value>, String> {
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
pub(super) fn nrpt_rule_of(
    name: &str,
    comment: &[String],
    names: &[String],
    servers: &str,
) -> Option<Value> {
    (comment == [OWNER]).then(|| {
        json!({"name":name,"namespace":names,"comment":OWNER,
            "servers":servers.split([';', ',', ' ']).filter(|server| !server.is_empty()).collect::<Vec<_>>()})
    })
}
#[cfg(windows)]
pub(super) fn nrpt_read() -> Result<Vec<Value>, String> {
    let Some(rules) = super::super::windows_registry::machine(NRPT_RULES)? else {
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
pub(super) fn nrpt_read() -> Result<Vec<Value>, String> {
    Err("the rules of names exist only on Windows".into())
}
pub(super) fn nrpt_apply(plan: &ClientPlan) -> Result<Vec<Value>, String> {
    powershell_with_timeout("$ErrorActionPreference='Stop'; $p=[Console]::In.ReadToEnd()|ConvertFrom-Json; foreach($n in $p.namespaces){ Add-DnsClientNrptRule -Namespace $n -NameServers $p.gateway -Comment $p.owner -ErrorAction Stop | Out-Null }; Clear-DnsClientCache",
        &json!({"owner":OWNER,"namespaces":plan.nrpt_namespaces,"gateway":plan.gateway}), NRPT_MUTATION_TIMEOUT)?;
    nrpt_read()
}
pub(super) fn nrpt_remove(rules: &[Value]) -> Result<(), String> {
    powershell_with_timeout("$ErrorActionPreference='Stop'; $p=[Console]::In.ReadToEnd()|ConvertFrom-Json; foreach($n in $p.names){ $r=Get-DnsClientNrptRule -Name $n -ErrorAction SilentlyContinue; if($r -and $r.Comment -eq $p.owner){Remove-DnsClientNrptRule -Name $n -Force -ErrorAction Stop} }; Clear-DnsClientCache",
        &json!({"owner":OWNER,"names":rules.iter().filter_map(|v|v.get("name").and_then(Value::as_str)).collect::<Vec<_>>()}), NRPT_MUTATION_TIMEOUT)?;
    Ok(())
}
pub(super) fn nrpt_rule_allowed(rule: &Value, plan: &ClientPlan) -> bool {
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
// A tiny read-only checkpoint exposes only whether privileged recovery is
// pending. The authoritative journal remains protected to Administrators/SYSTEM.
#[cfg(windows)]
pub(super) fn windows_observation_directory(create: bool) -> Result<PathBuf, String> {
    // Every change of the mode asks this, and almost nobody has the folder.
    // Starting PowerShell only to learn that takes from two to twenty seconds.
    let place = super::super::windows_service::program_data()?.join("BezVPN-observation");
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
pub(super) fn windows_smart_checkpoint_read() -> Result<(bool, bool), String> {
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
pub(super) fn nrpt_scope_matches(rules: &[Value], plan: &ClientPlan) -> bool {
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

//! Smart DNS, for the whole Mac and for one network.
use super::*;

pub(crate) fn hosts_apply(root: &Path, action: &str, confirmed: bool) -> Result<String> {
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
pub(crate) fn health_settings() -> Result<Value> {
    let mut v = normalize_health(&optional_json(
        &Path::new(SUPPORT).join("smart-dns-health.json"),
        json!({}),
    )?)?;
    v["needsPrivileges"] = json!(!Path::new(HELPER).exists());
    Ok(v)
}
pub(crate) fn smart_dns_on(root: &Path, service: Option<&str>) -> Result<()> {
    check_stop()?;
    if let Some(id) = service {
        valid_service_id(id)?;
    }
    privileged("dns-guard-check", None, 8)?;
    let vpns = checked(Path::new("/usr/sbin/scutil"), &["--nc", "list"], None, 4)?;
    if blocks_smart_dns(&vpns) {
        return Err("disable the other connected VPN before Smart DNS".into());
    }
    ensure_daemon(root)?;
    let rules = configuration::chosen_sites(root)?;
    let engine: Value =
        serde_json::from_slice(&read_file(&root.join("config.json"), MAX_FILE, false)?)?;
    let request = json!({"service":service.unwrap_or(""),"socksPort":DesktopSnapshot::read(root)?.socks_port,"rules":rules,
        "voicePort":bez_core::policy::smart_dns::voice_port(&engine),"claudeVoice":bez_core::policy::smart_dns::voice_hosts(&engine)});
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
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DnsScope {
    global: bool,
    services: Vec<String>,
}
pub(crate) fn dns_scope(root: &Path) -> Result<Option<DnsScope>> {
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
pub(crate) fn apply_dns_scope(root: &Path, scope: &DnsScope, policy: &Value) -> Result<()> {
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
pub(crate) fn tailscale_invoke(
    action: &str,
    config: Option<&bez_platform::adapters::tailscale_smart::ClientConfig>,
) -> Result<Value> {
    let input = config.map(serde_json::to_vec).transpose()?;
    let result = privileged(&format!("tailscale-smart-{action}"), input.as_deref(), 60)?;
    Ok(serde_json::from_str(&result.stdout)?)
}
pub(crate) fn apply_health_settings(settings: &Value) -> Result<Value> {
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
pub(crate) fn restore_service_dns(root: &Path, service: &str) -> Result<()> {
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
pub(crate) fn suspend_dns() -> Result<()> {
    privileged("dns-off", None, 35).map(|_| ())
}

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const DNS_PORT: u16 = 28153;
pub const HOSTS_BEGIN: &str = "# >>> bez vpn2 sni hosts >>>";
pub const HOSTS_END: &str = "# <<< bez vpn2 sni hosts <<<";

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct HealthSettings {
    pub mode: String,
    pub timeout: u64,
    pub attempts: u64,
    pub retry_delay: u64,
    pub interval: u64,
    pub grace: u64,
}
impl Default for HealthSettings {
    fn default() -> Self {
        Self {
            mode: "warn".into(),
            timeout: 12,
            attempts: 2,
            retry_delay: 1,
            interval: 60,
            grace: 2,
        }
    }
}
impl HealthSettings {
    pub fn parse(value: Value) -> Result<Self, String> {
        let settings: Self = serde_json::from_value(value)
            .map_err(|_| "Некорректные настройки проверки Smart DNS".to_owned())?;
        if !matches!(settings.mode.as_str(), "off" | "warn" | "strict") {
            return Err("Некорректный режим проверки Smart DNS".into());
        }
        for (name, value, low, high) in [
            ("timeout", settings.timeout, 2, 25),
            ("attempts", settings.attempts, 1, 3),
            ("retryDelay", settings.retry_delay, 0, 5),
            ("interval", settings.interval, 15, 600),
            ("grace", settings.grace, 0, 10),
        ] {
            if !(low..=high).contains(&value) {
                return Err(format!("Некорректное значение Smart DNS: {name}"));
            }
        }
        if settings.mode == "strict" && settings.budget_seconds() > 85 {
            return Err(
                "Строгая проверка: суммарный бюджет должен быть не больше 85 секунд".into(),
            );
        }
        Ok(settings)
    }
    pub fn budget_seconds(&self) -> u64 {
        2 * self.timeout * self.attempts + self.retry_delay * (self.attempts - 1) + self.grace
    }
}

pub fn valid_service(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| {
            if [8, 13, 18, 23].contains(&index) {
                byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        })
}

/// Inspect only the first unscoped resolver; a secondary/scoped localhost entry
/// does not establish that the current default resolver uses BezVPN.
pub fn primary_dns_applied(output: &str) -> bool {
    let mut started = false;
    let mut addresses = Vec::new();
    let mut ports = Vec::new();
    for line in output.lines().map(str::trim) {
        if line.starts_with("resolver #") {
            if started {
                break;
            }
            if line == "resolver #1" {
                started = true;
            }
            continue;
        }
        if !started {
            continue;
        }
        if line.starts_with("DNS configuration") {
            break;
        }
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let key = key.trim();
        if key.starts_with("nameserver[") && key.ends_with(']') {
            addresses.push(value.trim());
        }
        if key == "port" {
            ports.push(value.trim().parse::<u16>().ok());
        }
    }
    started && addresses == ["127.0.0.1"] && ports == [Some(DNS_PORT)]
}

/// Remove exactly the known managed block without rewriting foreign hosts data.
pub fn split_managed_hosts(input: &str) -> Result<(String, String), String> {
    let mut remaining = String::new();
    let mut saved = String::new();
    let mut inside = false;
    let mut seen = false;
    for line in input.split_inclusive('\n') {
        let marker = line.trim_end_matches(['\r', '\n']);
        if marker == HOSTS_BEGIN {
            if inside || seen {
                return Err("Multiple managed hosts blocks; refusing to rewrite hosts".into());
            }
            inside = true;
            seen = true;
        } else if marker == HOSTS_END && !inside {
            return Err("Unmatched managed hosts marker".into());
        }
        if inside {
            saved.push_str(line);
        } else {
            remaining.push_str(line);
        }
        if marker == HOSTS_END {
            inside = false;
        }
    }
    if inside {
        return Err("Incomplete managed hosts block".into());
    }
    Ok((remaining, saved))
}

pub fn restore_managed_hosts(current: &str, saved: &str) -> Result<String, String> {
    let (_, managed) = split_managed_hosts(current)?;
    if saved.is_empty() || !managed.is_empty() {
        return Ok(current.into());
    }
    let (foreign, block) = split_managed_hosts(saved)?;
    if !foreign.is_empty() || block.is_empty() {
        return Err("Invalid suspended hosts block".into());
    }
    let mut result = current.to_owned();
    if !result.is_empty() && !result.ends_with('\n') {
        result.push('\n');
    }
    result.push_str(saved);
    Ok(result)
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct PendingActivation {
    pub schema: String,
    pub before_active: bool,
    pub before_services: Vec<String>,
    pub global_before: bool,
}
impl PendingActivation {
    pub fn new(before_active: bool, before_services: Vec<String>, global_before: bool) -> Self {
        Self {
            schema: "bez.native-dns.pending.v1".into(),
            before_active,
            before_services,
            global_before,
        }
    }
    pub fn validate(&self) -> Result<(), String> {
        if self.schema != "bez.native-dns.pending.v1"
            || self.before_services.len() > 256
            || self.before_services.iter().any(|id| !valid_service(id))
            || (!self.before_active && !self.before_services.is_empty())
        {
            return Err("Invalid pending DNS activation journal".into());
        }
        Ok(())
    }
    pub fn newly_selected<'a>(&self, current: &'a [String]) -> Vec<&'a str> {
        current
            .iter()
            .filter(|id| !self.before_services.contains(id))
            .map(String::as_str)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn native_health_defaults_and_strict_budget_match_the_existing_contract() {
        let value = HealthSettings::parse(json!({})).unwrap();
        assert_eq!(value.mode, "warn");
        assert_eq!(value.interval, 60);
        assert_eq!(value.timeout, 12);
        assert!(HealthSettings::parse(json!({"mode":"strict","timeout":25,"attempts":3})).is_err());
        assert!(HealthSettings::parse(json!({"attempts":true})).is_err());
        assert!(HealthSettings::parse(json!({"unknown":1})).is_err());
        assert!(HealthSettings::parse(json!({"mode":"off"})).is_ok());
    }
    #[test]
    fn resolver_readback_requires_exact_primary_address_and_port() {
        assert!(primary_dns_applied("resolver #1\n nameserver[0] : 127.0.0.1\n port : 28153\nresolver #2\n nameserver[0] : 10.77.0.10\n"));
        assert!(!primary_dns_applied("resolver #1\n nameserver[0] : 10.77.0.10\nresolver #2\n nameserver[0] : 127.0.0.1\n port : 28153\n"));
        assert!(!primary_dns_applied(
            "resolver #1\n nameserver[0] : 127.0.0.1\n port : 53\n"
        ));
        assert!(!primary_dns_applied(
            "resolver #1\n nameserver[0] : 127.0.0.1\n nameserver[1] : 1.1.1.1\n port : 28153\n"
        ));
    }
    #[test]
    fn managed_hosts_pause_preserves_foreign_lines_and_refuses_ambiguous_blocks() {
        let input = format!("127.0.0.1 localhost\n{HOSTS_BEGIN}\n203.0.113.1 chatgpt.com\n{HOSTS_END}\n10.0.0.1 private\n");
        let (remaining, saved) = split_managed_hosts(&input).unwrap();
        assert!(remaining.contains("10.0.0.1 private"));
        assert!(!remaining.contains("chatgpt"));
        assert_eq!(
            restore_managed_hosts(&remaining, &saved).unwrap(),
            format!("{remaining}{saved}")
        );
        let foreign = format!("{remaining}{HOSTS_BEGIN}\n1.2.3.4 edited.example\n{HOSTS_END}\n");
        assert_eq!(restore_managed_hosts(&foreign, &saved).unwrap(), foreign);
        assert!(split_managed_hosts(&format!("{HOSTS_BEGIN}\nincomplete")).is_err());
        assert!(split_managed_hosts(&format!("{saved}{saved}")).is_err());
    }
    #[test]
    fn service_identifier_is_exact_and_cannot_be_a_path_or_option() {
        assert!(valid_service("12345678-1234-ABCD-1234-1234567890ab"));
        for value in [
            "../hosts",
            "-help",
            "1234",
            "12345678-1234-ABCD-1234-1234567890az",
        ] {
            assert!(!valid_service(value));
        }
    }
    #[test]
    fn recovery_restores_only_services_added_by_an_interrupted_activation() {
        let original = "12345678-1234-ABCD-1234-1234567890ab".to_owned();
        let added = "87654321-1234-ABCD-1234-1234567890ab".to_owned();
        let pending = PendingActivation::new(true, vec![original.clone()], false);
        pending.validate().unwrap();
        let current = vec![original, added.clone()];
        assert_eq!(pending.newly_selected(&current), vec![added.as_str()]);
        assert!(PendingActivation::new(false, current, false)
            .validate()
            .is_err());
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct HostsPolicy {
    pub schema: String,
    pub owner_uid: u32,
    pub edges: std::collections::BTreeMap<String, std::net::Ipv4Addr>,
}
impl HostsPolicy {
    pub fn parse_for(value: Value, uid: u32) -> Result<Self, String> {
        let policy: Self =
            serde_json::from_value(value).map_err(|_| "Invalid native hosts policy")?;
        if policy.schema != "bez.native-hosts-policy.v1"
            || uid == 0
            || policy.owner_uid != uid
            || (policy.edges.len() > 3
                || policy
                    .edges
                    .keys()
                    .any(|key| !["vpn2", "vusa", "fin"].contains(&key.as_str())))
            || policy.edges.values().any(|ip| {
                ip.is_unspecified()
                    || ip.is_private()
                    || ip.is_loopback()
                    || ip.is_link_local()
                    || ip.is_multicast()
                    || ip.is_broadcast()
                    || ip.octets()[0] == 0
            })
        {
            return Err("Invalid or unbound native hosts policy".into());
        }
        Ok(policy)
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostsProbeDecision {
    Verified,
    Confirmed,
    Confirmation,
    TlsFailure,
}
pub fn hosts_probe_decision(exit: i32, status: &str, confirmed: bool) -> HostsProbeDecision {
    if matches!(exit, 51 | 58 | 59 | 60 | 77 | 83 | 90 | 91) {
        HostsProbeDecision::TlsFailure
    } else if exit == 0 && matches!(status.parse::<u16>(), Ok(200..=399)) {
        HostsProbeDecision::Verified
    } else if confirmed {
        HostsProbeDecision::Confirmed
    } else {
        HostsProbeDecision::Confirmation
    }
}
pub fn has_localhost_mapping(content: &str) -> bool {
    content.lines().any(|line| {
        let mut words = line.split('#').next().unwrap_or("").split_whitespace();
        words.next() == Some("127.0.0.1") && words.any(|word| word == "localhost")
    })
}
/// Revert only our managed block when another owner edited foreign hosts lines.
/// An independently replaced managed block is not ours to overwrite.
pub fn conditional_hosts_rollback(
    current: &str,
    before: &str,
    after: &str,
) -> Result<Option<String>, String> {
    if current == after {
        return Ok(Some(before.into()));
    }
    if current == before {
        return Ok(Some(current.into()));
    }
    let (foreign, current_managed) = split_managed_hosts(current)?;
    let (_, after_managed) = split_managed_hosts(after)?;
    let (_, before_managed) = split_managed_hosts(before)?;
    if current_managed != after_managed {
        return Ok(None);
    }
    Ok(Some(restore_managed_hosts(&foreign, &before_managed)?))
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct PendingHosts {
    pub schema: String,
    pub owner_uid: u32,
    pub removing: bool,
    pub before: String,
    pub after: String,
}

#[cfg(test)]
mod hosts_tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn native_hosts_policy_rejects_uid_mismatch_and_unpinned_targets() {
        let value = json!({"schema":"bez.native-hosts-policy.v1","ownerUid":501,
            "edges":{"vpn2":"203.0.113.1","vusa":"203.0.113.2","fin":"203.0.113.3"}});
        assert!(HostsPolicy::parse_for(value.clone(), 501).is_ok());
        assert!(HostsPolicy::parse_for(value.clone(), 502).is_err());
        let mut bad = value;
        bad["edges"]["vusa"] = json!("127.0.0.1");
        assert!(HostsPolicy::parse_for(bad, 501).is_err());
    }
    #[test]
    fn explicit_hosts_confirmation_never_bypasses_a_tls_certificate_failure() {
        assert_eq!(
            hosts_probe_decision(0, "200", false),
            HostsProbeDecision::Verified
        );
        assert_eq!(
            hosts_probe_decision(0, "403", false),
            HostsProbeDecision::Confirmation
        );
        assert_eq!(
            hosts_probe_decision(7, "", true),
            HostsProbeDecision::Confirmed
        );
        for code in [51, 58, 59, 60, 77, 83, 90, 91] {
            assert_eq!(
                hosts_probe_decision(code, "", true),
                HostsProbeDecision::TlsFailure
            );
        }
    }
    #[test]
    fn conditional_hosts_rollback_preserves_foreign_edits_and_foreign_managed_replacement() {
        let before =
            format!("127.0.0.1 localhost\n{HOSTS_BEGIN}\n1.2.3.4 old.example\n{HOSTS_END}\n");
        let after =
            format!("127.0.0.1 localhost\n{HOSTS_BEGIN}\n2.3.4.5 new.example\n{HOSTS_END}\n");
        let current = format!("10.0.0.1 new-private\n{after}");
        assert_eq!(
            conditional_hosts_rollback(&current, &before, &after).unwrap(),
            Some(format!("10.0.0.1 new-private\n{before}"))
        );
        let foreign = current.replace("new.example", "foreign.example");
        assert_eq!(
            conditional_hosts_rollback(&foreign, &before, &after).unwrap(),
            None
        );
        assert!(has_localhost_mapping("127.0.0.1 custom localhost\n"));
        assert!(!has_localhost_mapping("# 127.0.0.1 localhost\n"));
    }
}

pub fn validate_fallback_config(config: &Value) -> Result<u16, String> {
    let has_tun = config
        .get("inbounds")
        .and_then(Value::as_array)
        .is_some_and(|items| {
            items.iter().any(|item| {
                item.get("type").and_then(Value::as_str) == Some("tun")
                    && item.get("tag").and_then(Value::as_str) == Some("tun-in")
            })
        });
    let socks = config
        .get("outbounds")
        .and_then(Value::as_array)
        .and_then(|items| {
            items
                .iter()
                .find(|item| item.get("tag").and_then(Value::as_str) == Some("bez-xray"))
        })
        .ok_or("Fallback VPN has no Xray SOCKS binding")?;
    let port = socks
        .get("server_port")
        .and_then(Value::as_u64)
        .and_then(|port| u16::try_from(port).ok())
        .filter(|port| *port >= 1024 && *port != DNS_PORT)
        .ok_or("Invalid fallback SOCKS port")?;
    if !has_tun
        || socks.get("type").and_then(Value::as_str) != Some("socks")
        || socks.get("server").and_then(Value::as_str) != Some("127.0.0.1")
    {
        return Err("Invalid installed fallback VPN template".into());
    }
    Ok(port)
}
pub fn fallback_config(template: &str, port: u16) -> Result<Value, String> {
    if template.matches("__SOCKS_PORT__").count() != 1 || port < 1024 || port == DNS_PORT {
        return Err("Invalid fallback VPN port or template placeholder".into());
    }
    let config: Value =
        serde_json::from_str(&template.replace("__SOCKS_PORT__", &port.to_string()))
            .map_err(|_| "Invalid installed fallback VPN JSON")?;
    if validate_fallback_config(&config)? != port {
        return Err("Fallback VPN SOCKS binding mismatch".into());
    }
    Ok(config)
}

#[cfg(test)]
mod fallback_tests {
    use super::*;
    #[test]
    fn fallback_template_only_accepts_a_bounded_loopback_socks_binding() {
        let template = r#"{"inbounds":[{"type":"tun","tag":"tun-in"}],"outbounds":[{"type":"socks","tag":"bez-xray","server":"127.0.0.1","server_port":__SOCKS_PORT__}]}"#;
        let config = fallback_config(template, 28108).unwrap();
        assert_eq!(config["outbounds"][0]["server_port"], 28108);
        assert!(fallback_config(template, 80).is_err());
        assert!(fallback_config(template, DNS_PORT).is_err());
        assert!(fallback_config(&template.replace("127.0.0.1", "remote.invalid"), 28108).is_err());
        assert!(fallback_config(&template.replace("__SOCKS_PORT__", "28108"), 28108).is_err());
    }
}

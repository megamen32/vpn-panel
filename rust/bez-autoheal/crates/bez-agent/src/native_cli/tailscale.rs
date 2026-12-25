//! Product lifecycle for selective Smart routing through an existing Tailscale.
use super::*;
use bez_platform::adapters::tailscale_smart::{
    client_plan_with_infrastructure, ClientConfig, ClientPlatform, Observation,
};

mod gateway_policy;

const CONFIG: &str = "tailscale-smart-config.json";
const MARKER: &str = "tailscale-smart.json";
const DEFAULT_GATEWAY: &str = "100.64.0.10";
type Invoke<'a> = dyn FnMut(&str, Option<&ClientConfig>) -> Result<Value> + 'a;

pub(super) fn sync_gateway_policy(root: &Path, value: &Value) -> Result<bool> {
    gateway_policy::sync(root, value)
}
fn configured_default_gateway() -> Result<String> {
    let infrastructure = bez_platform::adapters::infrastructure::load_infrastructure()?;
    Ok(infrastructure
        .routing
        .tailscale_gateway
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_GATEWAY.into()))
}

fn default_config(root: &Path) -> Result<ClientConfig> {
    normalize(&ClientConfig {
        gateway: configured_default_gateway()?,
        prefixes: vec!["203.0.113.1/32".into(), "198.18.0.0/15".into()],
        domains: gateway_policy::domains(root)?,
    })
}

fn normalize(config: &ClientConfig) -> Result<ClientConfig> {
    // Reuse the adapter's public validation/normalization without inspecting or
    // changing the current Tailscale account, exit node, routes or DNS.
    let infrastructure = bez_platform::adapters::infrastructure::load_infrastructure()?;
    let plan = client_plan_with_infrastructure(
        config,
        &Observation {
            backend_state: "Unknown".into(),
            accept_routes: false,
            peers: vec![],
            self_id: String::new(),
        },
        if cfg!(windows) {
            ClientPlatform::Windows
        } else {
            ClientPlatform::Macos
        },
        &infrastructure,
    )?;
    Ok(ClientConfig {
        gateway: plan.gateway,
        prefixes: plan.prefixes,
        domains: plan.domains,
    })
}
fn selected_config(root: &Path) -> Result<ClientConfig> {
    if root.join(CONFIG).try_exists()? {
        return normalize(&serde_json::from_slice(&read_file(
            &root.join(CONFIG),
            262_144,
            false,
        )?)?);
    }
    default_config(root)
}
fn validate_request(payload: &Value) -> Result<(String, Option<ClientConfig>)> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Request {
        action: String,
        #[serde(default)]
        config: Option<ClientConfig>,
    }
    let input: Request = serde_json::from_value(payload.clone()).map_err(|_| {
        "invalid_tailscale_request: expected action and optional Smart configuration"
    })?;
    if !matches!(input.action.as_str(), "plan" | "apply" | "restore")
        || (input.action == "restore" && input.config.is_some())
    {
        return Err(
            "invalid_tailscale_request: expected plan, apply or restore; restore takes no config"
                .into(),
        );
    }
    let config = input.config.as_ref().map(normalize).transpose()?;
    Ok((input.action, config))
}
fn verify_response(value: &Value, action: &str) -> Result<()> {
    #[cfg(windows)]
    let owner_matches = value["platform"] == "windows"
        && value["privileged"] == matches!(action, "apply" | "restore");
    #[cfg(not(windows))]
    let owner_matches = value["uid"] == uid();
    if value["schema"] != "bez.tailscale-smart.v1"
        || value["action"] != format!("tailscale-smart-{action}")
        || !owner_matches
        || value["verified"] != true
    {
        return Err(
            "Tailscale Smart helper identity or verification failed; no success assumed".into(),
        );
    }
    Ok(())
}
fn call(invoke: &mut Invoke<'_>, action: &str, config: Option<&ClientConfig>) -> Result<Value> {
    let value = invoke(action, config)?;
    verify_response(&value, action)?;
    Ok(value)
}
// Exact pre-Tailscale native helper emitted by the installer, with owner UID
// normalized. Only this positively identified trusted script is legacy; command
// failures or unknown/new helper bodies can never prove absence of a journal.
const LEGACY_HELPER_SHA256: &str =
    "d07760dea650c6a07339a4979463b70c6b5de21fd70c9221f5637c93c1bc53b5";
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
            == LEGACY_HELPER_SHA256,
    )
}
fn invoke(action: &str, config: Option<&ClientConfig>) -> Result<Value> {
    #[cfg(windows)]
    return windows::tailscale_invoke(action, config);
    if action == "status" && known_legacy_helper()? {
        return Ok(
            json!({"schema":"bez.tailscale-smart.v1","action":"tailscale-smart-status",
            "uid":uid(),"verified":true,"capability":"unsupported","legacyHelperSha256":LEGACY_HELPER_SHA256,
            "configured":false,"active":false,"source":"trusted-root-helper-dispatch"}),
        );
    }
    let input = config.map(serde_json::to_vec).transpose()?;
    let result = privileged(&format!("tailscale-smart-{action}"), input.as_deref(), 60)?;
    Ok(serde_json::from_str(&result.stdout)?)
}
fn conflicts(root: &Path) -> Result<Vec<String>> {
    let mut blockers = Vec::new();
    if root.join("service-smart-dns").try_exists()? {
        blockers.push("local_bez_conflict: выключите локальный Smart DNS через обычное управление Bez перед включением Tailscale Smart".into());
    }
    if root.join("vpn-native").try_exists()? {
        blockers.push(
            "local_bez_conflict: выключите локальный VPN/TUN Bez перед включением Tailscale Smart"
                .into(),
        );
    }
    Ok(blockers)
}
fn annotate(root: &Path, mut value: Value) -> Result<Value> {
    let conflicts = conflicts(root)?;
    if !conflicts.is_empty() {
        let mut blockers = value["plan"]["blockers"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        blockers.extend(conflicts.into_iter().map(Value::String));
        if !value["plan"].is_object() {
            value["plan"] = json!({});
        }
        value["plan"]["blockers"] = json!(blockers);
        value["plan"]["ready"] = json!(false);
        value["active"] = json!(false);
    }
    value["available"] = json!(true);
    value["domainSource"] = json!(match selected_config(root) {
        Ok(config) if same_configuration(&value, &config).unwrap_or(false) => {
            if root.join(CONFIG).try_exists()? {
                "explicit-config"
            } else {
                "server-policy"
            }
        }
        _ => "gateway-journal",
    });
    value["policyScope"]=json!("Gateway server Smart policy; local sticky and egress guard settings do not control the remote exit.");
    Ok(value)
}
fn unavailable(root: &Path, error: &dyn std::fmt::Display) -> Value {
    let config = selected_config(root).ok();
    json!({"schema":"bez.tailscale-smart.v1","available":false,"active":null,
        "configured":root.join(MARKER).exists(),"verified":false,
        "plan":{"ready":false,"gateway":config.as_ref().map(|c|&c.gateway),
            "domains":config.as_ref().map(|c|&c.domains),"prefixes":config.as_ref().map(|c|&c.prefixes),
            "connectionType":"unknown","blockers":[format!("Tailscale Smart недоступен: {}",error.to_string().chars().take(600).collect::<String>())]}})
}
fn status_with(root: &Path, invoke: &mut Invoke<'_>) -> Result<Value> {
    let state = (|| -> Result<Value> {
        let mut value = call(invoke, "status", None)?;
        if value["capability"] == "unsupported" {
            return Err("Установленный привилегированный компонент не поддерживает Tailscale Smart; обновите пакет Bez".into());
        }
        if value["configured"] != true || cfg!(windows) {
            let config = selected_config(root)?;
            value = call(invoke, "status", Some(&config))?;
        }
        annotate(root, value)
    })();
    Ok(match state {
        Ok(value) => value,
        Err(error) => unavailable(root, &error),
    })
}
fn same_configuration(value: &Value, expected: &ClientConfig) -> Result<bool> {
    let actual: ClientConfig = serde_json::from_value(json!({
        "gateway":value["plan"]["gateway"],"domains":value["plan"]["domains"],"prefixes":value["plan"]["prefixes"],
    }))?;
    Ok(normalize(&actual)? == *expected)
}
fn restore_verified(root: &Path, invoke: &mut Invoke<'_>) -> Result<Value> {
    let changed = call(invoke, "restore", None)?;
    if changed["restored"] != true {
        return Err("Tailscale Smart restore was not verified".into());
    }
    let mut after = call(invoke, "status", None)?;
    if after["configured"] != false || after["active"] != false {
        return Err(
            "Tailscale Smart restore readback is still configured; local marker retained".into(),
        );
    }
    remove_if_exists(&root.join(MARKER))?;
    after["restored"] = json!(true);
    after["available"] = json!(true);
    Ok(after)
}
fn command_with(root: &Path, payload: &Value, invoke: &mut Invoke<'_>) -> Result<Value> {
    let (action, explicit) = validate_request(payload)?;
    if action == "restore" {
        return restore_verified(root, invoke);
    }
    let config = match &explicit {
        Some(config) => config.clone(),
        None => selected_config(root)?,
    };
    if action == "plan" {
        return annotate(root, call(invoke, "plan", Some(&config))?);
    }
    let blockers = conflicts(root)?;
    if !blockers.is_empty() {
        return Err(blockers.join("; ").into());
    }
    check_stop()?;
    let changed = call(invoke, "apply", Some(&config))?;
    if changed["applied"] != true {
        return Err("Tailscale Smart apply was not verified".into());
    }
    let mut after = call(
        invoke,
        "status",
        if cfg!(windows) { Some(&config) } else { None },
    )?;
    if after["active"] != true
        || after["configured"] != true
        || !same_configuration(&after, &config)?
    {
        return Err(
            "Tailscale Smart apply readback did not confirm the requested configuration".into(),
        );
    }
    // Root-owned adapter journal remains authoritative if local persistence is
    // interrupted. Lifecycle cleanup queries it even when this marker is absent.
    if explicit.is_some() {
        atomic_write(&root.join(CONFIG), &serde_json::to_vec(&config)?)?;
    }
    atomic_write(
        &root.join(MARKER),
        &serde_json::to_vec(&json!({
            "schema":1,"verified":true,"uid":uid(),"config":config
        }))?,
    )?;
    after["applied"] = json!(true);
    annotate(root, after)
}
fn restore_with(root: &Path, invoke: &mut Invoke<'_>) -> Result<()> {
    let value = call(invoke, "status", None)?;
    if value["capability"] == "unsupported" {
        if value["legacyHelperSha256"] == LEGACY_HELPER_SHA256 && !root.join(MARKER).try_exists()? {
            return Ok(());
        }
        return Err(
            "Tailscale Smart helper cannot verify restoration of the existing state".into(),
        );
    }
    if value["configured"] == true {
        restore_verified(root, invoke)?;
    } else if value["configured"] == false && value["active"] == false {
        remove_if_exists(&root.join(MARKER))?;
    } else {
        return Err("Tailscale Smart configuration state is unknown".into());
    }
    Ok(())
}

// System-path egress evidence is valid only when scoped Smart DNS ownership is
// positively absent. This intentionally does not load a policy/default config.
fn system_dns_clear_with(root: &Path, invoke: &mut Invoke<'_>) -> bool {
    match fs::symlink_metadata(root.join(MARKER)) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        _ => return false,
    }
    let Ok(value) = call(invoke, "status", None) else {
        return false;
    };
    if value["configured"] != false || value["active"] != false || value["available"] == false {
        return false;
    }
    if value["capability"] == "unsupported" {
        value["legacyHelperSha256"] == LEGACY_HELPER_SHA256
            && value["source"] == "trusted-root-helper-dispatch"
    } else {
        value["capability"].is_null() || value["capability"] == "configuration-required"
    }
}
pub(super) fn system_dns_clear(root: &Path) -> bool {
    system_dns_clear_with(root, &mut invoke)
}

pub(super) fn status(root: &Path) -> Result<Value> {
    status_with(root, &mut invoke)
}
pub(super) fn command(root: &Path, payload: &Value) -> Result<Value> {
    command_with(root, payload, &mut invoke)
}
pub(super) fn restore_if_configured(root: &Path) -> Result<()> {
    restore_with(root, &mut invoke)
}

#[cfg(test)]
mod tests {
    use super::*;
    pub(super) fn root() -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "bez-tailscale-client-{}-{}",
            std::process::id(),
            secure_token().unwrap()
        ));
        fs::create_dir(&path).unwrap();
        path
    }
    fn config() -> ClientConfig {
        ClientConfig {
            gateway: DEFAULT_GATEWAY.into(),
            prefixes: vec!["203.0.113.1/32".into(), "198.18.0.0/15".into()],
            domains: vec!["claude.ai".into(), "example.org".into()],
        }
    }
    fn response(action: &str, active: bool, configured: bool) -> Value {
        json!({"schema":"bez.tailscale-smart.v1","action":format!("tailscale-smart-{action}"),
            "uid":uid(),"platform":if cfg!(windows){"windows"}else{"macos"},"privileged":matches!(action,"apply"|"restore"),"verified":true,"active":active,"configured":configured,
            "applied":true,"restored":true,"plan":{"ready":true,"gateway":DEFAULT_GATEWAY,
            "prefixes":["198.18.0.0/15","203.0.113.1/32"],"domains":["claude.ai","example.org"],
            "blockers":[],"connectionType":"direct"}})
    }
    #[test]
    fn tailscale_system_dns_clear_uses_authoritative_unconfigured_status_without_policy() {
        let root = root();
        assert!(default_config(&root).is_err());
        let mut calls = 0;
        let mut invoke = |action: &str, config: Option<&ClientConfig>| {
            calls += 1;
            assert_eq!(action, "status");
            assert!(config.is_none());
            let mut value = response(action, false, false);
            value["capability"] = json!("configuration-required");
            Ok(value)
        };
        assert!(system_dns_clear_with(&root, &mut invoke));
        assert_eq!(calls, 1);
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn tailscale_system_dns_clear_blocks_local_marker_and_marker_read_errors() {
        let root = root();
        fs::write(root.join(MARKER), b"{}").unwrap();
        let mut called = false;
        let mut invoke = |action: &str, _: Option<&ClientConfig>| {
            called = true;
            Ok(response(action, false, false))
        };
        assert!(!system_dns_clear_with(&root, &mut invoke));
        let invalid_root = root.join("not-a-directory");
        fs::write(&invalid_root, b"owned").unwrap();
        assert!(!system_dns_clear_with(&invalid_root, &mut invoke));
        assert!(!called);
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn tailscale_system_dns_clear_rejects_journals_unknown_state_and_untrusted_replies() {
        let root = root();
        let mut failed = |_: &str, _: Option<&ClientConfig>| Err("helper unavailable".into());
        assert!(!system_dns_clear_with(&root, &mut failed));
        for (field, bad) in [
            ("configured", json!(true)),
            ("configured", Value::Null),
            ("active", Value::Null),
            ("active", json!(true)),
            ("available", json!(false)),
            ("verified", json!(false)),
            ("schema", json!("other.schema")),
            ("action", json!("tailscale-smart-restore")),
            (
                if cfg!(windows) { "platform" } else { "uid" },
                if cfg!(windows) {
                    json!("other")
                } else {
                    json!(u64::from(uid()) + 1)
                },
            ),
            ("capability", json!("readback-unavailable")),
            ("capability", json!("unsupported")),
        ] {
            let mut value = response("status", false, false);
            value[field] = bad;
            let mut invoke = |_: &str, _: Option<&ClientConfig>| Ok(value.clone());
            assert!(
                !system_dns_clear_with(&root, &mut invoke),
                "{field}: {value}"
            );
        }
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn tailscale_system_dns_clear_allows_only_the_exact_verified_legacy_exception() {
        let root = root();
        let mut value = response("status", false, false);
        value["capability"] = json!("unsupported");
        value["legacyHelperSha256"] = json!(LEGACY_HELPER_SHA256);
        value["source"] = json!("trusted-root-helper-dispatch");
        let mut invoke = |_: &str, _: Option<&ClientConfig>| Ok(value.clone());
        assert!(system_dns_clear_with(&root, &mut invoke));
        fs::write(root.join(MARKER), b"{}").unwrap();
        assert!(!system_dns_clear_with(&root, &mut invoke));
        fs::remove_file(root.join(MARKER)).unwrap();
        value["legacyHelperSha256"] = json!("changed");
        let mut invoke = |_: &str, _: Option<&ClientConfig>| Ok(value.clone());
        assert!(!system_dns_clear_with(&root, &mut invoke));
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn tailscale_defaults_use_canonical_server_smart_and_ignore_disabled_local_groups() {
        let root = root();
        let value: Value =
            serde_json::from_str(include_str!("tailscale/fixtures/gateway-policy.json")).unwrap();
        assert!(
            default_config(&root).is_err(),
            "missing canonical cache must not silently use two local groups"
        );
        sync_gateway_policy(&root, &value).unwrap();
        let before = default_config(&root).unwrap();
        fs::write(root.join("recommended-policy.json"),br#"{"schema":2,"revision":"same","sites":{"youtube.com":"direct"},"groups":[{"id":"ai","enabled":false}]}"#).unwrap();
        let after = default_config(&root).unwrap();
        assert_eq!(before, after);
        assert_eq!(after.gateway, configured_default_gateway().unwrap());
        assert_eq!(after.domains, vec!["claude.ai", "youtube.com"]);
        assert!(!after.domains.contains(&"google.com".into()));
        let mut explicit = config();
        explicit.domains = vec!["custom.example".into()];
        fs::write(root.join(CONFIG), serde_json::to_vec(&explicit).unwrap()).unwrap();
        assert_eq!(
            selected_config(&root).unwrap().domains,
            vec!["custom.example"]
        );
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn tailscale_request_and_helper_identity_are_strict() {
        assert!(
            validate_request(&json!({"action":"apply","config":config(),"stateDir":"/etc"}))
                .is_err()
        );
        assert!(validate_request(&json!({"action":"restore","config":config()})).is_err());
        assert!(validate_request(&json!({"action":"shell"})).is_err());
        let mut wrong = response("apply", true, true);
        if cfg!(windows) {
            wrong["platform"] = json!("other");
        } else {
            wrong["uid"] = json!(u64::from(uid()) + 1);
        }
        assert!(verify_response(&wrong, "apply").is_err());
        wrong = response("apply", true, true);
        wrong["verified"] = json!(false);
        assert!(verify_response(&wrong, "apply").is_err());
        assert!(verify_response(&response("restore", false, false), "apply").is_err());
    }
    #[test]
    fn tailscale_apply_requires_independent_readback_before_persisting_marker() {
        let root = root();
        let mut calls = Vec::new();
        let payload = json!({"action":"apply","config":config()});
        let mut invoke = |action: &str, supplied: Option<&ClientConfig>| {
            calls.push(action.to_owned());
            if action == "apply" {
                assert_eq!(supplied.unwrap().gateway, DEFAULT_GATEWAY);
            }
            Ok(response(action, action == "status", true))
        };
        let result = command_with(&root, &payload, &mut invoke).unwrap();
        assert_eq!(result["active"], true);
        assert_eq!(calls, vec!["apply", "status"]);
        assert!(root.join(MARKER).exists());
        assert!(root.join(CONFIG).exists());
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn tailscale_failed_readback_never_creates_a_success_marker() {
        let root = root();
        let mut invoke = |action: &str, _: Option<&ClientConfig>| Ok(response(action, false, true));
        assert!(command_with(
            &root,
            &json!({"action":"apply","config":config()}),
            &mut invoke
        )
        .is_err());
        assert!(!root.join(MARKER).exists());
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn tailscale_apply_blocks_local_dns_or_tun_before_calling_helper() {
        for marker in ["service-smart-dns", "vpn-native"] {
            let root = root();
            fs::write(root.join(marker), "active").unwrap();
            let mut called = false;
            let mut invoke = |_: &str, _: Option<&ClientConfig>| {
                called = true;
                Ok(json!({}))
            };
            let error = command_with(
                &root,
                &json!({"action":"apply","config":config()}),
                &mut invoke,
            )
            .unwrap_err();
            assert!(error.to_string().contains("local_bez_conflict"));
            assert!(!called);
            assert!(root.join(marker).exists());
            fs::remove_dir_all(root).unwrap();
        }
    }
    #[test]
    fn tailscale_restore_requires_readback_and_preserves_explicit_configuration() {
        let root = root();
        fs::write(root.join(MARKER), b"{}").unwrap();
        fs::write(root.join(CONFIG), serde_json::to_vec(&config()).unwrap()).unwrap();
        let mut calls = Vec::new();
        let mut invoke = |action: &str, _: Option<&ClientConfig>| {
            calls.push(action.to_owned());
            Ok(response(action, false, false))
        };
        command_with(&root, &json!({"action":"restore"}), &mut invoke).unwrap();
        assert_eq!(calls, vec!["restore", "status"]);
        assert!(!root.join(MARKER).exists());
        assert!(root.join(CONFIG).exists());
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn tailscale_lifecycle_recovers_a_root_journal_even_without_local_marker() {
        let root = root();
        let mut count = 0;
        let mut invoke = |action: &str, _: Option<&ClientConfig>| {
            count += 1;
            Ok(response(action, false, count == 1))
        };
        restore_with(&root, &mut invoke).unwrap();
        assert_eq!(count, 3);
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn tailscale_unavailable_status_never_claims_an_active_or_ready_path() {
        let root = root();
        let mut invoke = |_: &str, _: Option<&ClientConfig>| Err("helper not installed".into());
        let value = status_with(&root, &mut invoke).unwrap();
        assert_eq!(value["available"], false);
        assert_ne!(value["active"], true);
        assert_eq!(value["plan"]["ready"], false);
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn tailscale_lifecycle_does_not_ignore_helper_failure_without_a_local_marker() {
        let root = root();
        let mut invoke = |_: &str, _: Option<&ClientConfig>| {
            Err("current helper failed after root journal commit".into())
        };
        assert!(restore_with(&root, &mut invoke).is_err());
        let mut wrong = response("status", false, false);
        if cfg!(windows) {
            wrong["platform"] = json!("other");
        } else {
            wrong["uid"] = json!(u64::from(uid()) + 1);
        }
        let mut invoke = |_: &str, _: Option<&ClientConfig>| Ok(wrong.clone());
        assert!(restore_with(&root, &mut invoke).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn tailscale_lifecycle_allows_only_verified_legacy_capability_without_a_marker() {
        let root = root();
        let mut legacy = response("status", false, false);
        legacy["capability"] = json!("unsupported");
        legacy["legacyHelperSha256"] = json!(LEGACY_HELPER_SHA256);
        let mut invoke = |_: &str, _: Option<&ClientConfig>| Ok(legacy.clone());
        restore_with(&root, &mut invoke).unwrap();
        fs::write(root.join(MARKER), b"{}").unwrap();
        assert!(restore_with(&root, &mut invoke).is_err());
        assert!(root.join(MARKER).exists());
        fs::remove_dir_all(root).unwrap();
    }
}

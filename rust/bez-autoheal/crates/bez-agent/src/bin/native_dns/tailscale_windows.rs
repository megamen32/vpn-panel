//! Standalone Windows entry point for the portable Tailscale Smart adapter.
use bez_platform::adapters::tailscale_smart::ClientConfig;
type Result<T> = std::result::Result<T, String>;
fn request(arguments: &[String], bytes: &[u8]) -> Result<(String, Option<ClientConfig>)> {
    let [fixed] = arguments else {
        return Err("expected one fixed tailscale-smart-status/plan/apply/restore action".into());
    };
    let action = fixed
        .strip_prefix("tailscale-smart-")
        .filter(|value| matches!(*value, "status" | "plan" | "apply" | "restore"))
        .ok_or("unsupported Tailscale Smart action")?;
    if bytes.len() > 1024 * 1024 {
        return Err("Tailscale Smart input exceeds size limit".into());
    }
    let config = if bytes.iter().all(u8::is_ascii_whitespace) {
        if matches!(action, "plan" | "apply") {
            return Err("plan/apply requires ClientConfig JSON on stdin".into());
        }
        None
    } else {
        if action == "restore" {
            return Err("restore does not accept a replacement configuration".into());
        }
        Some(serde_json::from_slice(bytes).map_err(|_| "invalid Tailscale Smart configuration")?)
    };
    Ok((action.into(), config))
}
#[cfg(windows)]
pub(super) fn execute(arguments: &[String]) -> Result<i32> {
    use bez_platform::adapters::tailscale_smart::{run_client, windows_client_state};
    use serde_json::json;
    use std::io::Read;
    let mut bytes = Vec::new();
    std::io::stdin()
        .take(1024 * 1024 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    let (action, config) = request(arguments, &bytes)?;
    let path = windows_client_state(action == "apply")?;
    let journal = path.join("tailscale-smart-state.json");
    let mut result = if action == "status" && config.is_none() && !journal.exists() {
        json!({"active":false,"configured":false,"capability":"configuration-required"})
    } else if action == "restore" && !journal.exists() {
        json!({"restored":true,"changed":false})
    } else {
        run_client(&action, config.as_ref(), &path)?
    };
    result["schema"] = json!("bez.tailscale-smart.v1");
    result["action"] = json!(format!("tailscale-smart-{action}"));
    result["platform"] = json!("windows");
    result["privileged"] = json!(true);
    result["verified"] = json!(true);
    println!(
        "{}",
        serde_json::to_string(&result).map_err(|e| e.to_string())?
    );
    Ok(0)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn standalone_windows_smart_accepts_only_fixed_actions_and_config() {
        let config = br#"{"gateway":"100.64.77.10","domains":["claude.ai"]}"#;
        for action in ["plan", "apply"] {
            let (selected, value) =
                request(&[format!("tailscale-smart-{action}")], config).unwrap();
            assert_eq!(selected, action);
            assert_eq!(value.unwrap().domains, ["claude.ai"]);
        }
        assert!(request(&["tailscale-smart-status".into()], b"")
            .unwrap()
            .1
            .is_none());
        assert!(request(&["tailscale-smart-restore".into()], b"")
            .unwrap()
            .1
            .is_none());
    }
    #[test]
    fn standalone_windows_smart_rejects_replaced_owner_state_or_restore_config() {
        let config = br#"{"gateway":"100.64.77.10","domains":["claude.ai"]}"#;
        for arguments in [
            vec![
                "tailscale-smart-apply".into(),
                "--owner-uid".into(),
                "501".into(),
            ],
            vec![
                "tailscale-smart-apply".into(),
                "--state-dir".into(),
                "C:\\Windows".into(),
            ],
            vec!["tailscale-smart-shell".into()],
        ] {
            assert!(request(&arguments, config).is_err());
        }
        assert!(request(&["tailscale-smart-restore".into()], config).is_err());
        assert!(request(&["tailscale-smart-apply".into()], b"").is_err());
        assert!(request(
            &["tailscale-smart-apply".into()],
            br#"{"gateway":"100.64.77.10","domains":["claude.ai"],"stateDir":"C:\\Windows"}"#
        )
        .is_err());
    }
}

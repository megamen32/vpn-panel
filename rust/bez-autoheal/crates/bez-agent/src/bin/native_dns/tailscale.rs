//! Fixed privileged bridge for the domain-scoped Tailscale adapter.
use super::{acquire_lock, exists, support, trusted, Context, Result, MAX_BYTES};
use bez_platform::adapters::tailscale_smart::{run_client_as_user, ClientConfig};
use serde_json::{json, Value};
use std::fs;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;

const JOURNAL: &str = "tailscale-smart-state.json";
fn state_dir(uid: u32) -> Result<PathBuf> {
    let parent = support("tailscale-smart");
    let path = parent.join(uid.to_string());
    for directory in [&parent, &path] {
        trusted(directory, true)?;
        if fs::metadata(directory).map_err(|e| e.to_string())?.mode() & 0o777 != 0o700 {
            return Err("Tailscale Smart journal directory must be private".into());
        }
    }
    for name in [JOURNAL, "tailscale-smart.lock"] {
        let file = path.join(name);
        if exists(&file) {
            trusted(&file, false)?;
            if fs::metadata(&file).map_err(|e| e.to_string())?.mode() & 0o777 != 0o600 {
                return Err("Tailscale Smart journal must be private".into());
            }
        }
    }
    Ok(path)
}
pub(super) fn configured(uid: u32) -> Result<bool> {
    let parent = support("tailscale-smart");
    if !exists(&parent) {
        return Ok(false);
    }
    let path = state_dir(uid)?;
    Ok(exists(&path.join(JOURNAL)))
}
fn decode_request(action: &str, bytes: &[u8]) -> Result<Option<ClientConfig>> {
    if bytes.len() > MAX_BYTES {
        return Err("Tailscale Smart input exceeds size limit".into());
    }
    if bytes.iter().all(u8::is_ascii_whitespace) {
        return if matches!(action, "plan" | "apply") {
            Err("Tailscale Smart plan/apply requires a configuration".into())
        } else {
            Ok(None)
        };
    }
    if action == "restore" {
        return Err("Tailscale Smart restore does not accept a replacement configuration".into());
    }
    let config: ClientConfig =
        serde_json::from_slice(bytes).map_err(|_| "Invalid Tailscale Smart configuration")?;
    Ok(Some(config))
}
fn project_readback(action: &str, configured: bool, result: Result<Value>) -> Result<Value> {
    match result {
        Err(error) if action == "status" && configured => Ok(json!({
            "configured":true,"active":null,"capability":"readback-unavailable",
            "plan":{"ready":false,"blockers":[format!("Tailscale Smart readback unavailable: {error}")]}
        })),
        value => value,
    }
}

pub(super) fn execute(context: &Context, action: &str) -> Result<i32> {
    let action = action
        .strip_prefix("tailscale-smart-")
        .filter(|value| matches!(*value, "status" | "plan" | "apply" | "restore"))
        .ok_or("Unsupported Tailscale Smart action")?;
    let mut bytes = Vec::new();
    std::io::stdin()
        .take(MAX_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    let config = decode_request(action, &bytes)?;
    let path = state_dir(context.uid)?;
    let _lock = if matches!(action, "apply" | "restore") {
        acquire_lock(false)?
    } else {
        None
    };
    if action == "apply" {
        context.cancellation()?;
        if exists(&support("smart-dns-network.plist")) || exists(&support("smart-dns-pending.json"))
        {
            return Err(
                "именами сайтов сейчас управляет Smart DNS. Выберите другой способ подключения, и режим Tailscale включится".into(),
            );
        }
    }
    let has_journal = exists(&path.join(JOURNAL));
    let outcome = if action == "status" && config.is_none() && !has_journal {
        Ok(json!({"active":false,"configured":false,"capability":"configuration-required"}))
    } else if action == "restore" && !has_journal {
        Ok(json!({"restored":true,"changed":false}))
    } else {
        run_client_as_user(action, config.as_ref(), &path, context.uid)
    };
    let mut result = project_readback(action, has_journal, outcome)?;
    if action == "apply" && context.stop_requested() {
        let rollback = run_client_as_user("restore", None, &path, context.uid);
        return Err(match rollback {
            Ok(_) => "Tailscale Smart cancelled by STOP and restored".into(),
            Err(error) => {
                format!("Tailscale Smart cancelled by STOP; restore needs attention: {error}")
            }
        });
    }
    let map = result
        .as_object_mut()
        .ok_or("Invalid Tailscale Smart adapter response")?;
    map.insert(
        "schema".into(),
        Value::String("bez.tailscale-smart.v1".into()),
    );
    map.insert(
        "action".into(),
        Value::String(format!("tailscale-smart-{action}")),
    );
    map.insert("uid".into(), Value::from(context.uid));
    map.insert("verified".into(), Value::Bool(true));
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
    fn protected_journal_remains_authoritative_when_live_status_is_unavailable() {
        let value = project_readback("status", true, Err("Tailscale disconnected".into())).unwrap();
        assert_eq!(value["configured"], true);
        assert!(value["active"].is_null());
        assert_eq!(value["plan"]["ready"], false);
        assert!(project_readback("apply", true, Err("failure".into())).is_err());
        assert!(project_readback("status", false, Err("failure".into())).is_err());
    }

    #[test]
    fn rejects_caller_selected_journal_and_restore_configuration() {
        let body = br#"{"gateway":"100.64.77.10","domains":["claude.ai"],"stateDir":"/etc"}"#;
        assert!(decode_request("apply", body).is_err());
        assert!(decode_request(
            "restore",
            br#"{"gateway":"100.64.77.10","domains":["claude.ai"]}"#
        )
        .is_err());
        assert!(decode_request("plan", b"").is_err());
        assert!(decode_request("apply", b" \n").is_err());
        assert!(decode_request("status", b"").unwrap().is_none());
    }
}

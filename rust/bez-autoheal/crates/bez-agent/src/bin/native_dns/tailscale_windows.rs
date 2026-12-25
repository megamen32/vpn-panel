//! Windows DNS adapter entry point for the unified native BezVPN client.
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
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct HandoffRequest {
    schema: String,
    request_id: String,
    action: String,
    #[serde(default)]
    config: Option<ClientConfig>,
}
fn handoff_config(action: &str, nonce: &str, bytes: &[u8]) -> Result<Option<ClientConfig>> {
    if bytes.len() > 1024 * 1024
        || nonce.len() != 64
        || !nonce.bytes().all(|v| v.is_ascii_hexdigit())
    {
        return Err("invalid elevation request bound".into());
    }
    let value: HandoffRequest =
        serde_json::from_slice(bytes).map_err(|_| "invalid elevation request")?;
    if value.schema != "bez.windows.elevation.request.v1"
        || value.request_id != nonce
        || value.action != action
        || !matches!(action, "tailscale-smart-apply" | "tailscale-smart-restore")
    {
        return Err("elevation request identity mismatch".into());
    }
    let bytes = value
        .config
        .as_ref()
        .map(serde_json::to_vec)
        .transpose()
        .map_err(|e| e.to_string())?
        .unwrap_or_default();
    Ok(request(&[action.into()], &bytes)?.1)
}
#[cfg(windows)]
fn perform(action: &str, config: Option<&ClientConfig>) -> Result<serde_json::Value> {
    use bez_platform::adapters::tailscale_smart::{
        observe_windows_client, run_client, windows_client_state, windows_smart_checkpoint,
    };
    use serde_json::json;
    let mut result = if matches!(action, "status" | "plan") {
        observe_windows_client(action, config)?
    } else {
        // This outer lock includes the public checkpoint, so a competing
        // privileged action cannot clear another transaction's pending bit.
        // The shared adapter also holds its existing journal lock internally.
        let path = windows_client_state(true)?;
        use std::os::windows::fs::OpenOptionsExt;
        let _operation = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .share_mode(0)
            .open(path.join("tailscale-smart-operation.lock"))
            .map_err(|error| {
                format!("another Smart operation is active or its lock is unavailable: {error}")
            })?;
        let journal = path.join("tailscale-smart-state.json");
        windows_smart_checkpoint(true, "changing")?;
        let outcome = if action == "restore" && !journal.exists() {
            Ok(json!({"restored":true,"changed":false}))
        } else {
            run_client(action, config, &path)
        };
        let configured = match std::fs::symlink_metadata(&journal) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            _ => true,
        };
        let active = std::fs::read(&journal)
            .ok()
            .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
            .is_some_and(|v| v["phase"] == "active");
        windows_smart_checkpoint(
            configured,
            if configured {
                if active {
                    "active"
                } else {
                    "changing"
                }
            } else {
                "off"
            },
        )?;
        outcome?
    };
    result["schema"] = json!("bez.tailscale-smart.v1");
    result["action"] = json!(format!("tailscale-smart-{action}"));
    result["platform"] = json!("windows");
    result["privileged"] = json!(matches!(action, "apply" | "restore"));
    result["verified"] = json!(true);
    Ok(result)
}
#[cfg(windows)]
fn handoff(arguments: &[String]) -> Result<i32> {
    use serde_json::{json, Value};
    use std::{
        fs::OpenOptions,
        io::{Read, Seek, SeekFrom, Write},
        os::windows::fs::{MetadataExt, OpenOptionsExt},
        path::Path,
    };
    let [action, request_flag, request_path, response_flag, response_path, id_flag, nonce] =
        arguments
    else {
        return Err("invalid elevation command".into());
    };
    if request_flag != "--request-file"
        || response_flag != "--response-file"
        || id_flag != "--request-id"
    {
        return Err("invalid elevation options".into());
    }
    let input = Path::new(request_path);
    let output = Path::new(response_path);
    if !input.is_absolute()
        || !output.is_absolute()
        || input.parent() != output.parent()
        || input.file_name().and_then(|v| v.to_str())
            != Some(format!(".tailscale-{nonce}.request.json").as_str())
        || output.file_name().and_then(|v| v.to_str())
            != Some(format!(".tailscale-{nonce}.response.json").as_str())
    {
        return Err("invalid elevation handoff paths".into());
    }
    let mut request_file = OpenOptions::new()
        .read(true)
        .share_mode(0)
        .custom_flags(0x0020_0000)
        .open(input)
        .map_err(|e| e.to_string())?;
    let metadata = request_file.metadata().map_err(|e| e.to_string())?;
    if !metadata.is_file()
        || metadata.file_attributes() & 0x400 != 0
        || metadata.len() > 1024 * 1024
    {
        return Err("unsafe elevation input".into());
    }
    let mut bytes = Vec::new();
    Read::by_ref(&mut request_file)
        .take(1024 * 1024 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    let config = handoff_config(action, nonce, &bytes)?;
    drop(request_file);
    // Hold the existing output handle exclusively across the elevated action.
    // A user cannot replace it with a link after validation, and this helper
    // never creates or overwrites an arbitrary administrator-owned file.
    let mut response = OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(0)
        .custom_flags(0x0020_0000)
        .open(output)
        .map_err(|e| e.to_string())?;
    let metadata = response.metadata().map_err(|e| e.to_string())?;
    if !metadata.is_file() || metadata.file_attributes() & 0x400 != 0 || metadata.len() > 4096 {
        return Err("unsafe elevation output".into());
    }
    let mut pending = Vec::new();
    Read::by_ref(&mut response)
        .take(4097)
        .read_to_end(&mut pending)
        .map_err(|e| e.to_string())?;
    let pending: Value =
        serde_json::from_slice(&pending).map_err(|_| "invalid elevation output sentinel")?;
    if pending["schema"] != "bez.windows.elevation.result.v1"
        || pending["requestId"] != *nonce
        || pending["pending"] != true
    {
        return Err("elevation output identity mismatch".into());
    }
    let action = action
        .strip_prefix("tailscale-smart-")
        .ok_or("invalid elevation action")?;
    let result = perform(action, config.as_ref());
    let code = if result.is_ok() { 0 } else { 1 };
    let value = match result {
        Ok(value) => {
            json!({"schema":"bez.windows.elevation.result.v1","requestId":nonce,"ok":true,"result":value})
        }
        Err(error) => {
            json!({"schema":"bez.windows.elevation.result.v1","requestId":nonce,"ok":false,"error":error})
        }
    };
    let bytes = serde_json::to_vec(&value).map_err(|e| e.to_string())?;
    response
        .seek(SeekFrom::Start(0))
        .and_then(|_| response.write_all(&bytes))
        .and_then(|_| response.set_len(bytes.len() as u64))
        .and_then(|_| response.sync_all())
        .map_err(|e| e.to_string())?;
    Ok(code)
}
#[cfg(windows)]
pub(super) fn execute(arguments: &[String]) -> Result<i32> {
    use std::io::Read;
    if arguments.len() > 1 {
        return handoff(arguments);
    }
    let mut bytes = Vec::new();
    std::io::stdin()
        .take(1024 * 1024 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    let (action, config) = request(arguments, &bytes)?;
    println!("{}", perform(&action, config.as_ref())?);
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn windows_smart_elevation_rejects_replaced_nonce_action_and_extra_fields() {
        let nonce = "a".repeat(64);
        let request = serde_json::json!({"schema":"bez.windows.elevation.request.v1","requestId":nonce,"action":"tailscale-smart-apply","config":{"gateway":"100.64.77.10","domains":["claude.ai"]}});
        assert!(handoff_config(
            "tailscale-smart-apply",
            &nonce,
            &serde_json::to_vec(&request).unwrap()
        )
        .is_ok());
        assert!(handoff_config(
            "tailscale-smart-restore",
            &nonce,
            &serde_json::to_vec(&request).unwrap()
        )
        .is_err());
        assert!(handoff_config(
            "tailscale-smart-apply",
            &"b".repeat(64),
            &serde_json::to_vec(&request).unwrap()
        )
        .is_err());
        let mut wrong = request.clone();
        wrong["stateDir"] = serde_json::json!("C:\\Windows");
        assert!(handoff_config(
            "tailscale-smart-apply",
            &nonce,
            &serde_json::to_vec(&wrong).unwrap()
        )
        .is_err());
    }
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

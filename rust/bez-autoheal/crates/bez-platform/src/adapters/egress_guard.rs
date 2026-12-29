//! Expiring egress grants applied by the Xray supervisor as well as the UI owner.
use crate::runtime_update::hash_bytes;
use serde_json::{json, Value};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

pub const PREFIX: &str = "bez-egress-guard-";
pub const LEASE_FILE: &str = "egress-guard-lease.json";
pub const APPLIED_FILE: &str = "egress-guard-applied.json";
pub fn validate_blocker(config: &Value) -> Result<(), String> {
    let blockers = config["outbounds"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|row| row["tag"] == "bez-egress-block")
        .collect::<Vec<_>>();
    if blockers.len() != 1
        || *blockers[0] != json!({"tag":"bez-egress-block","protocol":"blackhole"})
    {
        return Err(
            "reserved egress blocker is missing, duplicated or not canonical blackhole".into(),
        );
    }
    Ok(())
}
pub fn routing(
    config: &Value,
    lease: &Value,
    source_revision: &str,
    now: u64,
    engine_pid: u32,
) -> Result<Value, String> {
    validate_blocker(config)?;
    let mut routing = config["routing"].clone();
    let rules = routing["rules"]
        .as_array_mut()
        .ok_or("missing routing rules")?;
    let bound = engine_pid > 1
        && lease["enginePid"] == engine_pid
        && lease["schema"] == 1
        && lease["configRevision"] == source_revision;
    for rule in rules {
        let Some(tag) = rule["ruleTag"]
            .as_str()
            .filter(|tag| tag.starts_with(PREFIX))
        else {
            continue;
        };
        if rule["network"] != "tcp" {
            continue;
        }
        let grant = &lease["grants"][tag];
        let checked = grant["checkedAtUnixMs"].as_u64().unwrap_or(u64::MAX);
        let expiry = grant["expiresAtUnixMs"].as_u64().unwrap_or(0);
        let target = grant["outboundTag"].as_str().unwrap_or("");
        let valid_target = config["outbounds"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|out| {
                out["tag"] == target
                    && (bez_domain::is_server_protocol(out["protocol"].as_str())
                        || matches!(out["protocol"].as_str(), Some("socks" | "http" | "freedom")))
            });
        if bound
            && checked <= now
            && now < expiry
            && expiry.saturating_sub(checked) <= 120_000
            && valid_target
        {
            rule["outboundTag"] = json!(target);
            rule.as_object_mut()
                .ok_or("invalid guard rule")?
                .remove("balancerTag");
        } else {
            rule["outboundTag"] = json!("bez-egress-block");
            rule.as_object_mut()
                .ok_or("invalid guard rule")?
                .remove("balancerTag");
        }
    }
    Ok(routing)
}
fn read_json(path: &Path, limit: u64) -> Result<(Vec<u8>, Value), String> {
    let meta = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if !meta.is_file() || meta.file_type().is_symlink() || meta.len() > limit {
        return Err("unsafe egress guard file".into());
    }
    let bytes = fs::read(path).map_err(|e| e.to_string())?;
    if bytes.len() as u64 > limit {
        return Err("egress guard file too large".into());
    }
    let value = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
    Ok((bytes, value))
}
fn write_json(path: &Path, value: &Value) -> Result<(), String> {
    let parent = path.parent().ok_or("missing guard state directory")?;
    let time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_nanos();
    let temp = parent.join(format!(".egress-{}-{time}.json", std::process::id()));
    let result = (|| -> Result<(), String> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&temp).map_err(|e| e.to_string())?;
        file.write_all(&serde_json::to_vec(value).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
        file.sync_all().map_err(|e| e.to_string())?;
        fs::rename(&temp, path).map_err(|e| e.to_string())?;
        Ok(())
    })();
    let _ = fs::remove_file(temp);
    result
}
struct GuardLock {
    _file: std::fs::File,
}
impl GuardLock {
    fn acquire(root: &Path) -> Result<Self, String> {
        let path = root.join("egress-guard-runtime.lock");
        if let Ok(meta) = fs::symlink_metadata(&path) {
            if !meta.is_file() || meta.file_type().is_symlink() {
                return Err("unsafe guard lock".into());
            }
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            let mut options = OpenOptions::new();
            options.read(true).write(true).create(true).truncate(false);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
            }
            #[cfg(windows)]
            {
                use std::os::windows::fs::OpenOptionsExt;
                options.share_mode(0);
            }
            match options.open(&path) {
                Ok(file) => {
                    #[cfg(unix)]
                    {
                        use std::os::fd::AsRawFd;
                        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) }
                            == 0
                        {
                            return Ok(Self { _file: file });
                        }
                    }
                    #[cfg(not(unix))]
                    {
                        return Ok(Self { _file: file });
                    }
                }
                Err(error) => {
                    #[cfg(not(windows))]
                    {
                        return Err(error.to_string());
                    }
                    #[cfg(windows)]
                    {
                        let _ = error;
                    }
                }
            }
            if std::time::Instant::now() >= deadline {
                return Err("egress guard writer busy".into());
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }
}
struct ApiOutput {
    success: bool,
    stdout: Vec<u8>,
}
fn api_output(
    binary: &Path,
    args: &[&str],
    root: &Path,
    timeout: std::time::Duration,
) -> Result<ApiOutput, String> {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_nanos();
    let path = root.join(format!(".egress-api-{}-{nonce}", std::process::id()));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(&path).map_err(|e| e.to_string())?;
    let result = (|| -> Result<ApiOutput, String> {
        let mut command = Command::new(binary);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            command.creation_flags(0x0800_0000);
        }
        let mut child = command
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::from(file))
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| e.to_string())?;
        let deadline = std::time::Instant::now() + timeout;
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => {}
                Err(error) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(error.to_string());
                }
            }
            if std::time::Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                return Err("egress guard API timed out".into());
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        };
        if fs::metadata(&path).map_err(|e| e.to_string())?.len() > 262144 {
            return Err("egress guard API output too large".into());
        }
        Ok(ApiOutput {
            success: status.success(),
            stdout: fs::read(&path).map_err(|e| e.to_string())?,
        })
    })();
    let _ = fs::remove_file(path);
    result
}
fn override_target(text: &str) -> Option<&str> {
    let mut section: Option<usize> = None;
    let mut seen = [false; 2];
    let mut rows = [false; 2];
    let mut targets: [Option<&str>; 2] = [None, None];
    for line in text.lines().map(str::trim).filter(|line| !line.is_empty()) {
        if let Some(label) = line.strip_prefix('-') {
            let index = match label.trim().trim_end_matches(':') {
                "Selecting Override" => 0,
                "Selects" => 1,
                _ => return None,
            };
            if seen[index] {
                return None;
            }
            seen[index] = true;
            section = Some(index);
            continue;
        }
        let index = section?;
        let fields = line.split_whitespace().collect::<Vec<_>>();
        if rows[index] || !(1..=2).contains(&fields.len()) || fields[0] != "1" {
            return None;
        }
        rows[index] = true;
        if let Some(target) = fields.get(1) {
            if target.len() > 128
                || !target
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            {
                return None;
            }
            targets[index] = Some(target);
        }
    }
    (seen == [true, true] && rows == [true, true])
        .then_some(targets[0])
        .flatten()
}
fn revoked_for_engine(applied: &Value, engine_pid: u32) -> bool {
    engine_pid > 1 && applied["enginePid"] == engine_pid && applied["revoked"] == true
}
/// Static high-priority rules point to dedicated fail-closed guard balancers.
/// Updating their override does not reload routing or reset normal sticky pins.
pub fn sync(
    binary: &Path,
    source_config: &Path,
    runtime_config: Option<&Value>,
    engine_pid: u32,
) -> Result<Value, String> {
    let root = source_config
        .parent()
        .ok_or("guard source directory missing")?;
    let _lock = GuardLock::acquire(root)?;
    let (source_bytes, source) = read_json(source_config, 8 * 1024 * 1024)?;
    let config = runtime_config.unwrap_or(&source);
    let enabled = config["routing"]["rules"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|rule| {
            rule["ruleTag"]
                .as_str()
                .is_some_and(|tag| tag.starts_with(PREFIX))
        });
    if !enabled {
        return Ok(json!({"enabled":false,"applied":false}));
    }
    let revision = hash_bytes(&source_bytes);
    let lease = read_json(&root.join(LEASE_FILE), 262_144)
        .ok()
        .map(|(_, value)| value)
        .unwrap_or(Value::Null);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_millis()
        .min(u128::from(u64::MAX)) as u64;
    let desired = routing(config, &lease, &revision, now, engine_pid)?;
    let guard_rules = desired["rules"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|rule| {
            rule["network"] == "tcp"
                && rule["ruleTag"]
                    .as_str()
                    .is_some_and(|tag| tag.starts_with(PREFIX))
        })
        .cloned()
        .collect::<Vec<_>>();
    let digest = hash_bytes(&serde_json::to_vec(&guard_rules).map_err(|e| e.to_string())?);
    let applied = read_json(&root.join(APPLIED_FILE), 262_144)
        .ok()
        .map(|(_, value)| value)
        .unwrap_or(Value::Null);
    if engine_pid > 0
        && applied["enginePid"] == engine_pid
        && applied["configRevision"] == revision
        && applied["ruleRevision"] == digest
    {
        return Ok(
            json!({"enabled":true,"applied":false,"enginePid":engine_pid,"configRevision":revision,"ruleRevision":digest,"revoked":applied["revoked"]==true}),
        );
    }
    let inbound = config["inbounds"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|row| row["tag"] == "bez-api")
        .ok_or("guard API inbound missing")?;
    if inbound["listen"] != "127.0.0.1" {
        return Err("guard API must be loopback".into());
    }
    let port = inbound["port"]
        .as_u64()
        .filter(|port| *port > 0 && *port <= 65535)
        .ok_or("guard API port invalid")?;
    let server = if cfg!(target_os = "android") {
        let control = root.join(bez_core::policy::own_entrances::CONTROL);
        format!("--server=unix:{}", control.display())
    } else {
        format!("--server=127.0.0.1:{port}")
    };
    let mut targets = serde_json::Map::new();
    let mut revoked = revoked_for_engine(&applied, engine_pid);
    for rule in desired["rules"]
        .as_array()
        .ok_or("missing guard rules")?
        .iter()
        .filter(|rule| {
            rule["network"] == "tcp"
                && rule["ruleTag"]
                    .as_str()
                    .is_some_and(|tag| tag.starts_with(PREFIX))
        })
    {
        let tag = rule["ruleTag"].as_str().ok_or("missing guard tag")?;
        let target = rule["outboundTag"].as_str().ok_or("missing guard target")?;
        targets.insert(tag.into(), json!(target));
        if engine_pid > 0
            && applied["enginePid"] == engine_pid
            && target == "bez-egress-block"
            && applied["targets"][tag]
                .as_str()
                .is_some_and(|old| old != "bez-egress-block")
        {
            revoked = true;
        }
        let original = config["routing"]["rules"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|row| row["ruleTag"] == tag)
            .ok_or("guard source rule missing")?;
        if original["balancerTag"] != tag || original.get("outboundTag").is_some() {
            return Err("guard source must use its dedicated balancer".into());
        }
        let balancer = config["routing"]["balancers"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|row| row["tag"] == tag)
            .ok_or("guard balancer missing")?;
        if balancer["selector"] != json!(["bez-egress-block"])
            || balancer["fallbackTag"] != "bez-egress-block"
        {
            return Err("guard balancer is not fail-closed".into());
        }
        let response = api_output(
            binary,
            &["api", "bo", &server, "--timeout=3", "-b", tag, target],
            root,
            std::time::Duration::from_secs(5),
        )?;
        if !response.success {
            return Err("Xray did not accept egress guard rules".into());
        }
        let response = api_output(
            binary,
            &["api", "bi", &server, "--timeout=3", tag],
            root,
            std::time::Duration::from_secs(5),
        )?;
        if !response.success {
            return Err("egress guard readback failed".into());
        }
        let text = std::str::from_utf8(&response.stdout).map_err(|_| "invalid guard readback")?;
        if override_target(text) != Some(target) {
            return Err("egress guard readback mismatch".into());
        }
    }
    let receipt = json!({"schema":1,"enabled":true,"applied":true,"enginePid":engine_pid,
        "configRevision":revision,"ruleRevision":digest,"appliedAtUnixMs":now,"targets":targets,"revoked":revoked});
    write_json(&root.join(APPLIED_FILE), &receipt)?;
    Ok(receipt)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn strict_override_rejects_duplicate_partial_and_extra_output() {
        for text in [
   "- Selecting Override:\n1 foreign\n",
   "- Selecting Override:\n1 foreign\n1 other\n- Selects:\n1 other\n",
   "- Selecting Override:\n1 foreign\n- Selecting Override:\n1 foreign\n- Selects:\n1 other\n",
   "- Selecting Override:\n1 foreign\n- Selects:\n1 other\ntrailing noise\n",
   "- Selecting Override:\n1 foreign extra\n- Selects:\n1 other\n",
  ] { assert_eq!(override_target(text),None,"{text}"); }
    }
    #[test]
    fn reads_actual_xray_override_without_confusing_strategy_selection() {
        assert_eq!(
            override_target("  - Selecting Override:\n    1 foreign\n  - Selects:\n    1 other\n"),
            Some("foreign")
        );
        assert_eq!(
            override_target("  - Selecting Override:\n    1 \n  - Selects:\n    1 other\n"),
            None
        );
    }

    fn config() -> Value {
        json!({"outbounds":[{"tag":"foreign","protocol":"vless"},{"tag":"direct","protocol":"freedom"},{"tag":"bez-egress-block","protocol":"blackhole"}],"routing":{"domainStrategy":"AsIs","balancers":[{"tag":"group","selector":["foreign"],"fallbackTag":"foreign"}],"rules":[
        {"ruleTag":"bez-canary-node-foreign","inboundTag":["probe"],"outboundTag":"foreign"},
        {"ruleTag":"bez-egress-guard-claude-udp","network":"udp","domain":["domain:claude.ai"],"outboundTag":"bez-egress-block"},
        {"ruleTag":"bez-egress-guard-claude","network":"tcp","domain":["domain:claude.ai"],"outboundTag":"bez-egress-block"},
        {"ruleTag":"existing-direct","domain":["domain:claude.ai"],"outboundTag":"direct"}
        ]}})
    }
    fn lease() -> Value {
        json!({"schema":1,"configRevision":"revision","enginePid":77,"grants":{"bez-egress-guard-claude":{"outboundTag":"foreign","checkedAtUnixMs":1000,"expiresAtUnixMs":121000}}})
    }
    #[test]
    fn only_fresh_bound_tcp_grant_overrides_default_block() {
        let config = config();
        let active = routing(&config, &lease(), "revision", 2000, 77).unwrap();
        assert_eq!(active["rules"][2]["outboundTag"], "foreign");
        assert_eq!(active["rules"][1]["outboundTag"], "bez-egress-block");
        assert_eq!(active["rules"][0]["outboundTag"], "foreign");
        assert_eq!(active["rules"][3]["outboundTag"], "direct");
    }
    #[test]
    fn stale_missing_malformed_unknown_target_and_new_config_stay_blocked() {
        let config = config();
        let mut wrong = lease();
        wrong["grants"]["bez-egress-guard-claude"]["outboundTag"] = json!("missing");
        let mut long = lease();
        long["grants"]["bez-egress-guard-claude"]["expiresAtUnixMs"] = json!(99999999);
        for (lease, rev, now) in [
            (lease(), "revision", 121000),
            (Value::Null, "revision", 2000),
            (lease(), "new", 2000),
            (wrong, "revision", 2000),
            (long, "revision", 2000),
            (lease(), "revision", 500),
        ] {
            assert_eq!(
                routing(&config, &lease, rev, now, 77).unwrap()["rules"][2]["outboundTag"],
                "bez-egress-block"
            );
        }
    }
    #[test]
    fn restart_cannot_reuse_previous_engine_grant() {
        let config = config();
        for pid in [0, 1, 78] {
            assert_eq!(
                routing(&config, &lease(), "revision", 2000, pid).unwrap()["rules"][2]
                    ["outboundTag"],
                "bez-egress-block"
            );
        }
        let mut old = lease();
        old.as_object_mut().unwrap().remove("enginePid");
        assert_eq!(
            routing(&config, &old, "revision", 2000, 77).unwrap()["rules"][2]["outboundTag"],
            "bez-egress-block"
        );
    }
    #[test]
    fn guard_rejects_missing_conflicting_or_duplicate_blocker() {
        for blocker in [
            vec![],
            vec![json!({"tag":"bez-egress-block","protocol":"freedom"})],
            vec![
                json!({"tag":"bez-egress-block","protocol":"blackhole"}),
                json!({"tag":"bez-egress-block","protocol":"blackhole"}),
            ],
        ] {
            let mut config = config();
            config["outbounds"]
                .as_array_mut()
                .unwrap()
                .retain(|row| row["tag"] != "bez-egress-block");
            config["outbounds"].as_array_mut().unwrap().extend(blocker);
            assert!(routing(&config, &lease(), "revision", 2000, 77).is_err());
        }
    }

    #[test]
    fn revocation_remains_latched_until_the_engine_changes() {
        let applied = json!({"enginePid":77,"revoked":true,"ruleRevision":"old"});
        assert!(revoked_for_engine(&applied, 77));
        assert!(!revoked_for_engine(&applied, 78));
        assert!(!revoked_for_engine(&applied, 0));
        assert!(!revoked_for_engine(
            &json!({"enginePid":77,"revoked":false}),
            77
        ));
    }
}

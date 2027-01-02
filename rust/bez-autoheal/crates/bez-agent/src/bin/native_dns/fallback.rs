//! Stop-only cleanup of the legacy macOS VPN and its interrupted transactions.
use super::{
    daemon, exists, loaded, read_json, remove, run, save, service, support, try_run, Context,
    Result,
};
use bez_platform::adapters::macos_xray::TUNNEL_SERVICE as VPN;
use serde_json::Value;
use std::path::Path;
use std::time::Duration;

const CONFIG: &str = "/Library/Application Support/BezVPN/vpn-tun.json";
const PENDING: &str = "native-fallback-pending.json";
const PAUSED: &str = "native-fallback-migration.json";
const OWNER: &str = "native-fallback-owner.json";

impl Context {
    pub(super) fn fallback_off(&self) -> Result<()> {
        self.stop_fallback_runtime()?;
        remove(&support(PENDING))?;
        remove(&support(PAUSED))?;
        self.stop_idle_watch()
    }

    pub(super) fn recover_fallback(&self) -> Result<()> {
        // Old journals may describe a running preimage. Never replay it:
        // the supported rollback target is the previous Xray runtime.
        if exists(&support(PENDING)) || exists(&support(PAUSED)) {
            self.fallback_off()?;
        }
        Ok(())
    }

    pub(super) fn fallback_health(&self) -> Result<()> {
        if !exists(&support(OWNER)) {
            return Ok(());
        }
        let owner = read_json(&support(OWNER))?;
        if owner.get("schema").and_then(Value::as_str) != Some("bez.native-fallback.owner.v1")
            || owner.get("ownerUid").and_then(Value::as_u64) != Some(u64::from(self.uid))
        {
            return Err("Unbound fallback VPN owner record".into());
        }
        if !self.fallback_running()? {
            self.stop_fallback_runtime()?;
            save(
                &support("native-fallback-last-error"),
                b"Fallback VPN process exited; runtime removed without automatic reactivation.",
                0o644,
            )?;
        }
        Ok(())
    }
    fn fallback_running(&self) -> Result<bool> {
        let output = try_run(
            "/bin/launchctl",
            &["print", &service(VPN)],
            None,
            Duration::from_secs(3),
        )?;
        Ok(output.success
            && String::from_utf8_lossy(&output.stdout)
                .lines()
                .any(|line| line.trim() == "state = running"))
    }
    fn stop_fallback_runtime(&self) -> Result<()> {
        if loaded(VPN)? {
            let result = run(
                "/bin/launchctl",
                &["bootout", &service(VPN)],
                None,
                Duration::from_secs(8),
            );
            if loaded(VPN)? {
                return Err(result
                    .err()
                    .unwrap_or_else(|| "Fallback VPN did not stop".into()));
            }
        }
        remove(&daemon(VPN))?;
        remove(Path::new(CONFIG))?;
        remove(&support(OWNER))
    }
}

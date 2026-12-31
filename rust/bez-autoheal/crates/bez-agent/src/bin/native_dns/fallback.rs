//! Native lifecycle for the retained Go sing-box fallback backend.
//! REMOVE_AFTER(2027-06-30): a Mac migrating from 1.5.x can still have
//! a running legacy full VPN or an unfinished recovery journal. Keep the
//! restart path for rollback if switching that Mac to native Xray fails.
use super::{
    daemon, exists, loaded, read_json, read_plist, read_text, remove, run, save, save_plist,
    service, support, trusted, try_run, Context, Result, ENGINE, MAX_BYTES,
};
use crate::model::{fallback_config, validate_fallback_config, HealthSettings};
use bez_platform::adapters::macos_xray::TUNNEL_SERVICE as VPN;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::path::Path;
use std::time::Duration;

const CONFIG: &str = "/Library/Application Support/BezVPN/vpn-tun.json";
const PENDING: &str = "native-fallback-pending.json";
const OWNER: &str = "native-fallback-owner.json";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Pending {
    schema: String,
    owner_uid: u32,
    removing: bool,
    was_running: bool,
    before_config: Option<Value>,
    before_plist: Option<Value>,
}
/// REMOVE_AFTER(2027-12-31): a change that 1.4 has not finished holds the
/// service with its earlier name; it comes back with the one it has now.
fn named_now(mut plist: Value) -> Value {
    if plist["Label"] == "com.bezrabotnyi.bez-vpn" {
        plist["Label"] = json!(VPN);
    }
    plist
}
fn valid_plist(plist: &Value) -> bool {
    plist.get("Label").and_then(Value::as_str) == Some(VPN)
        && plist.get("ProgramArguments") == Some(&json!([ENGINE, "run", "-c", CONFIG]))
}
impl Context {
    pub(super) fn fallback_on(&self, port: u16) -> Result<()> {
        self.cancellation()?;
        trusted(Path::new(ENGINE), false)?;
        let config = fallback_config(&read_text(&support("tun-template.json"))?, port)?;
        TcpStream::connect_timeout(
            &SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
            Duration::from_secs(2),
        )
        .map_err(|_| "Local Xray SOCKS listener is unavailable")?;
        let was_loaded = loaded(VPN)?;
        let was_running = self.fallback_running()?;
        let before_config = if exists(Path::new(CONFIG)) {
            Some(read_json(Path::new(CONFIG))?)
        } else {
            None
        };
        let before_plist = if exists(&daemon(VPN)) {
            Some(read_plist(&daemon(VPN))?)
        } else {
            None
        };
        if let Some(previous) = &before_config {
            validate_fallback_config(previous)?;
        }
        if before_plist
            .as_ref()
            .is_some_and(|plist| !valid_plist(plist))
            || (was_loaded && (before_config.is_none() || before_plist.is_none()))
        {
            return Err("Existing fallback VPN state is incomplete or unrecognized".into());
        }
        if before_config.as_ref() == Some(&config) && was_running {
            self.install_watch(true, &HealthSettings::default())?;
            self.fallback_mark_owned()?;
            return self.cancellation();
        }
        let check_path = support("native-fallback-check.json");
        save(
            &check_path,
            &serde_json::to_vec(&config).map_err(|e| e.to_string())?,
            0o600,
        )?;
        let checked = run(
            ENGINE,
            &[
                "check",
                "-c",
                check_path.to_str().ok_or("Invalid fallback check path")?,
            ],
            None,
            Duration::from_secs(8),
        );
        remove(&check_path)?;
        checked?;
        let pending = Pending {
            schema: "bez.native-fallback.pending.v1".into(),
            owner_uid: self.uid,
            removing: false,
            was_running,
            before_config,
            before_plist,
        };
        self.fallback_journal(&pending)?;
        let changed = (|| {
            self.cancellation()?;
            self.stop_fallback_runtime()?;
            save(
                Path::new(CONFIG),
                &serde_json::to_vec(&config).map_err(|e| e.to_string())?,
                0o600,
            )?;
            save_plist(
                &daemon(VPN),
                &json!({
                    "Label": VPN, "ProgramArguments": [ENGINE, "run", "-c", CONFIG],
                    "RunAtLoad": true, "KeepAlive": false,
                    "StandardOutPath": "/Library/Logs/BezVPN-tun.log",
                    "StandardErrorPath": "/Library/Logs/BezVPN-tun.log"
                }),
            )?;
            self.start_fallback_runtime(false)?;
            self.cancellation()?;
            if read_json(Path::new(CONFIG))? != config || !self.fallback_running()? {
                return Err("Fallback VPN readback failed".into());
            }
            self.fallback_mark_owned()?;
            remove(&support(PENDING))?;
            remove(&support("native-fallback-last-error"))?;
            Ok(())
        })();
        if let Err(error) = changed {
            if let Err(rollback) = self.recover_fallback() {
                return Err(format!("{error}; fallback rollback pending: {rollback}"));
            }
            return Err(error);
        }
        Ok(())
    }
    pub(super) fn fallback_off(&self) -> Result<()> {
        if self.stop_requested() {
            // Emergency shutdown cannot depend on a working journal or the
            // ability to register a guardian. Stop the fixed service first.
            self.stop_fallback_runtime()?;
            remove(&support(PENDING))?;
            return self.stop_idle_watch();
        }
        if !exists(&daemon(VPN))
            && !exists(Path::new(CONFIG))
            && !exists(&support(OWNER))
            && !loaded(VPN)?
        {
            return Ok(());
        }
        let pending = Pending {
            schema: "bez.native-fallback.pending.v1".into(),
            owner_uid: self.uid,
            removing: true,
            was_running: false,
            before_config: None,
            before_plist: None,
        };
        self.fallback_journal(&pending)?;
        self.recover_fallback()
    }
    fn fallback_journal(&self, pending: &Pending) -> Result<()> {
        let bytes = serde_json::to_vec(pending).map_err(|e| e.to_string())?;
        if bytes.len() > MAX_BYTES {
            return Err("Fallback recovery journal exceeds size limit".into());
        }
        save(&support(PENDING), &bytes, 0o600)?;
        if let Err(error) = self.install_watch(true, &HealthSettings::default()) {
            remove(&support(PENDING))?;
            return Err(error);
        }
        Ok(())
    }
    pub(super) fn recover_fallback(&self) -> Result<()> {
        if !exists(&support(PENDING)) {
            return Ok(());
        }
        let mut pending: Pending = serde_json::from_value(read_json(&support(PENDING))?)
            .map_err(|_| "Invalid fallback VPN recovery journal")?;
        pending.before_plist = pending.before_plist.map(named_now);
        if pending.schema != "bez.native-fallback.pending.v1"
            || pending.owner_uid != self.uid
            || pending
                .before_plist
                .as_ref()
                .is_some_and(|plist| !valid_plist(plist))
            || (pending.was_running
                && (pending.before_config.is_none() || pending.before_plist.is_none()))
        {
            return Err("Invalid or unbound fallback VPN recovery journal".into());
        }
        if let Some(config) = &pending.before_config {
            validate_fallback_config(config)?;
        }
        self.stop_fallback_runtime()?;
        if !pending.removing && !self.stop_requested() {
            if let Some(config) = pending.before_config {
                save(
                    Path::new(CONFIG),
                    &serde_json::to_vec(&config).map_err(|e| e.to_string())?,
                    0o600,
                )?;
            }
            if let Some(plist) = pending.before_plist {
                save_plist(&daemon(VPN), &plist)?;
            }
            if pending.was_running {
                self.start_fallback_runtime(true)?;
                self.fallback_mark_owned()?;
            }
        }
        if self.stop_requested() {
            self.stop_fallback_runtime()?;
        }
        remove(&support(PENDING))?;
        self.stop_idle_watch()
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
    fn fallback_mark_owned(&self) -> Result<()> {
        save(
            &support(OWNER),
            &serde_json::to_vec(
                &json!({"schema":"bez.native-fallback.owner.v1","ownerUid":self.uid}),
            )
            .map_err(|e| e.to_string())?,
            0o600,
        )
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
    fn start_fallback_runtime(&self, restoring: bool) -> Result<()> {
        run(
            "/bin/launchctl",
            &["enable", &service(VPN)],
            None,
            Duration::from_secs(5),
        )?;
        run(
            "/bin/launchctl",
            &[
                "bootstrap",
                "system",
                daemon(VPN).to_str().ok_or("Invalid fallback daemon path")?,
            ],
            None,
            Duration::from_secs(8),
        )?;
        for _ in 0..10 {
            if self.fallback_running()? {
                return Ok(());
            }
            if restoring {
                std::thread::sleep(Duration::from_millis(250));
            } else {
                self.pause(Duration::from_millis(250))?;
            }
        }
        Err("Fallback VPN process did not start".into())
    }
}

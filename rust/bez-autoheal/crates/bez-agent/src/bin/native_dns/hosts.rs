//! Root-owned hosts controls share the DNS lock and guardian. User input selects
//! an installed edge name; it never supplies an address, file path or command.
use super::{
    daemon, exists, flush_dns, now, read_bounded, read_json, read_text, remove, save, support,
    trusted, try_run_guarded, Context, Result, HOSTS, LABEL, MAX_BYTES, TEMP_ID,
};
use crate::model::{
    conditional_hosts_rollback, has_localhost_mapping, hosts_probe_decision, restore_managed_hosts,
    split_managed_hosts, HostsPolicy, HostsProbeDecision, PendingHosts, HOSTS_BEGIN, HOSTS_END,
};
use bez_platform::policy::hosts::{
    hosts_address_from_subscription, hosts_plan, render_hosts_block, HostsInput,
};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::time::Duration;

impl Context {
    pub(super) fn hosts_policy(&self) -> Result<HostsPolicy> {
        HostsPolicy::parse_for(read_json(&support("native-hosts-policy.json"))?, self.uid)
    }
    pub(super) fn apply_hosts(&self, action: &str) -> Result<()> {
        let confirmed = action.starts_with("hosts-confirm-");
        let target = action
            .strip_prefix("hosts-confirm-")
            .or_else(|| action.strip_prefix("hosts-"))
            .ok_or("Unsupported hosts action")?;
        if !matches!(target, "vpn2" | "vusa" | "fin" | "off") {
            return Err("Unsupported hosts edge".into());
        }
        if exists(&support("smart-dns-network.plist"))
            || exists(&support("smart-dns-hosts"))
            || exists(&daemon(LABEL))
        {
            return Err("Switch off Smart DNS before changing hosts".into());
        }
        let block = if target == "off" {
            String::new()
        } else {
            self.cancellation()?;
            // The installed policy only binds the owner. The address must come
            // from the current panel/subscription configuration, never from the
            // public build-time infrastructure example.
            self.hosts_policy()?;
            let subscription = read_json(&support("config.json"))?;
            let ip = hosts_address_from_subscription(&subscription, target)
                .map_err(|error| error.to_string())?
                .to_string();
            let resolve = format!("chatgpt.com:443:{ip}");
            let output = try_run_guarded(
                "/usr/bin/curl",
                &[
                    "-q",
                    "-4",
                    "--noproxy",
                    "*",
                    "--silent",
                    "--show-error",
                    "--connect-timeout",
                    "4",
                    "--max-time",
                    "9",
                    "--resolve",
                    &resolve,
                    "--output",
                    "/dev/null",
                    "--write-out",
                    "%{http_code}",
                    "https://chatgpt.com/robots.txt",
                ],
                None,
                Duration::from_secs(11),
                Some(&self.stop),
            );
            self.cancellation()?;
            let (exit, status) = match output {
                Ok(output) => (
                    output.code,
                    String::from_utf8_lossy(&output.stdout).trim().to_owned(),
                ),
                Err(_) => (-1, String::new()),
            };
            match hosts_probe_decision(exit, &status, confirmed) {
                HostsProbeDecision::TlsFailure => return Err("TLS certificate verification failed; hosts unchanged".into()),
                HostsProbeDecision::Confirmation => return Err(format!("BEZ_CONFIRM_HOSTS_UNVERIFIED: Проверка HTTPS для {target} ({ip}) не прошла. Записи hosts пока не изменены.")),
                HostsProbeDecision::Confirmed => eprintln!("BezVPN: applying explicitly confirmed hosts target {target} without successful HTTPS verification"),
                HostsProbeDecision::Verified => {}
            }
            render_hosts_block(
                &hosts_plan(HostsInput::parse(target, &ip).map_err(|error| error.to_string())?),
                HOSTS_BEGIN,
                HOSTS_END,
            )
            .map_err(|error| error.to_string())?
        };
        let before = read_text(Path::new(HOSTS))?;
        let (foreign, _) = split_managed_hosts(&before)?;
        let after = restore_managed_hosts(&foreign, &block)?;
        if !has_localhost_mapping(&before) || !has_localhost_mapping(&after) {
            return Err("Refusing hosts update without a localhost mapping".into());
        }
        if before == after {
            return Ok(());
        }
        if before.len() > MAX_BYTES || after.len() > MAX_BYTES {
            return Err("Hosts file exceeds size limit".into());
        }
        self.backup_hosts(&before)?;
        let pending = PendingHosts {
            schema: "bez.native-hosts.pending.v1".into(),
            owner_uid: self.uid,
            removing: target == "off",
            before,
            after,
        };
        let journal = support("native-hosts-pending.json");
        save(
            &journal,
            &serde_json::to_vec(&pending).map_err(|e| e.to_string())?,
            0o600,
        )?;
        if let Err(error) = self.install_watch(true, &crate::model::HealthSettings::default()) {
            remove(&journal)?;
            return Err(error);
        }
        let result = (|| {
            if target != "off" {
                self.cancellation()?;
            }
            if read_text(Path::new(HOSTS))? != pending.before {
                return Err("Hosts changed before activation; retry".into());
            }
            save(Path::new(HOSTS), pending.after.as_bytes(), 0o644)?;
            flush_dns();
            if read_text(Path::new(HOSTS))? != pending.after {
                return Err("Hosts update readback failed".into());
            }
            if target != "off" {
                self.cancellation()?;
            }
            remove(&journal)?;
            remove(&support("native-hosts-last-error"))?;
            Ok(())
        })();
        if let Err(error) = result {
            if let Err(rollback) = self.recover_hosts() {
                return Err(format!("{error}; hosts rollback: {rollback}"));
            }
            return Err(error);
        }
        self.stop_idle_watch()?;
        println!(
            "bez-hosts: {} verified",
            if target == "off" {
                "managed entries removed"
            } else {
                target
            }
        );
        Ok(())
    }
    pub(super) fn recover_hosts(&self) -> Result<()> {
        let journal = support("native-hosts-pending.json");
        if !exists(&journal) {
            return Ok(());
        }
        let pending: PendingHosts =
            serde_json::from_slice(&read_bounded(&journal, 12 * MAX_BYTES + 4096)?)
                .map_err(|_| "Invalid pending hosts journal")?;
        if pending.schema != "bez.native-hosts.pending.v1"
            || pending.owner_uid != self.uid
            || pending.before.len() > MAX_BYTES
            || pending.after.len() > MAX_BYTES
            || !has_localhost_mapping(&pending.before)
            || !has_localhost_mapping(&pending.after)
        {
            return Err("Invalid or unbound pending hosts journal".into());
        }
        let current = read_text(Path::new(HOSTS))?;
        let restored = if pending.removing {
            // Complete an explicitly requested removal after a crash. Never
            // reactivate the old edge while handling STOP or hosts-off.
            conditional_hosts_rollback(&current, &pending.after, &pending.before)?
        } else {
            conditional_hosts_rollback(&current, &pending.before, &pending.after)?
        };
        let independent = restored.is_none();
        if let Some(restored) = restored {
            if !has_localhost_mapping(&restored) {
                return Err("Hosts recovery would remove localhost".into());
            }
            if restored != current {
                if read_text(Path::new(HOSTS))? != current {
                    return Err("Hosts changed during conditional restore".into());
                }
                save(Path::new(HOSTS), restored.as_bytes(), 0o644)?;
                flush_dns();
                if read_text(Path::new(HOSTS))? != restored {
                    return Err("Hosts restore readback failed".into());
                }
            }
        }
        remove(&journal)?;
        if independent {
            save(&support("native-hosts-last-error"), b"Hosts changed independently; conditional rollback preserved the current managed block.", 0o644)?;
        }
        self.stop_idle_watch()?;
        if independent {
            return Err("Hosts changed independently; current managed block was preserved".into());
        }
        Ok(())
    }
    fn backup_hosts(&self, content: &str) -> Result<()> {
        let directory = support("hosts-backups");
        if !exists(&directory) {
            fs::create_dir(&directory).map_err(|e| e.to_string())?;
            fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))
                .map_err(|e| e.to_string())?;
        }
        trusted(&directory, true)?;
        let filename = format!(
            "hosts-{}-{}-{}",
            now(),
            std::process::id(),
            TEMP_ID.fetch_add(1, Ordering::Relaxed)
        );
        save(&directory.join(filename), content.as_bytes(), 0o600)?;
        let mut owned = Vec::new();
        for entry in fs::read_dir(&directory).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            if name.strip_prefix("hosts-").is_some_and(|suffix| {
                !suffix.is_empty()
                    && suffix
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || byte == b'-')
            }) {
                trusted(&entry.path(), false)?;
                owned.push((
                    entry
                        .metadata()
                        .and_then(|m| m.modified())
                        .map_err(|e| e.to_string())?,
                    entry.path(),
                ));
            }
        }
        owned.sort_by_key(|row| std::cmp::Reverse(row.0));
        for (_, path) in owned.iter().skip(5) {
            remove(path)?;
        }
        Ok(())
    }
}

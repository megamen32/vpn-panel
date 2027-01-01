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
    hosts_plan, hosts_subscription_servers, is_public_hosts_ipv4, render_hosts_block, HostsEdge,
    HostsInput, HostsPlanError,
};
use serde_json::Value;
use std::fs;
use std::net::Ipv4Addr;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

fn is_server_name(server: &str) -> bool {
    let name = server.strip_suffix('.').unwrap_or(server);
    name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn subscription_hosts_input(
    subscription: &Value,
    target: &str,
    mut lookup_ipv4: impl FnMut(&str) -> Vec<Ipv4Addr>,
) -> Result<HostsInput> {
    let edge = HostsEdge::parse(target).map_err(|error| error.to_string())?;
    // Keep an already usable literal ahead of DNS-dependent candidates.
    let servers = || hosts_subscription_servers(subscription, edge);
    if let Some(address) = servers()
        .filter_map(|server| server.parse().ok())
        .find(|&ip| is_public_hosts_ipv4(ip))
    {
        return Ok(HostsInput { edge, address });
    }
    let names =
        || servers().filter(|server| server.parse::<Ipv4Addr>().is_err() && is_server_name(server));
    if let Some(address) = names().find_map(|name| {
        lookup_ipv4(name)
            .into_iter()
            .find(|&ip| is_public_hosts_ipv4(ip))
    }) {
        return Ok(HostsInput { edge, address });
    }
    if let Some(name) = names().next() {
        return Err(format!(
            "Hosts edge {target}: no subscription server name (starting with {name}) resolved to a public IPv4 address; hosts unchanged"
        ));
    }
    Err(HostsPlanError::NoSubscriptionAddress {
        edge: target.to_owned(),
    }
    .to_string())
}

fn host_lookup_ipv4(output: &[u8]) -> Vec<Ipv4Addr> {
    String::from_utf8_lossy(output)
        .lines()
        .filter_map(|line| line.trim_start().strip_prefix("ip_address:"))
        .filter_map(|value| value.trim().parse().ok())
        .collect()
}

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
            let deadline = Instant::now() + Duration::from_secs(8);
            let input = subscription_hosts_input(&subscription, target, |name| {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() || self.cancellation().is_err() {
                    return Vec::new();
                }
                try_run_guarded(
                    "/usr/bin/dscacheutil",
                    &["-q", "host", "-a", "name", name],
                    None,
                    left.min(Duration::from_secs(3)),
                    Some(&self.stop),
                )
                .ok()
                .filter(|output| output.success)
                .map_or_else(Vec::new, |output| host_lookup_ipv4(&output.stdout))
            });
            self.cancellation()?;
            let input = input?;
            let ip = input.address;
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
            render_hosts_block(&hosts_plan(input), HOSTS_BEGIN, HOSTS_END)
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const SERVER: &str = "edge.example.invalid";

    fn named_subscription() -> Value {
        json!({"outbounds": [
            {"tag": "us-direct", "server": "other.example.invalid"},
            {"tag": "de-direct", "settings": {"vnext": [{"address": SERVER}]}}
        ]})
    }

    #[test]
    fn named_subscription_pins_resolved_public_ipv4() {
        // Synthetic resolver answer, not an operator endpoint or live lookup.
        let public = Ipv4Addr::from(*b"BEZ!");
        let input = subscription_hosts_input(&named_subscription(), "vpn2", |name| {
            assert_eq!(name, SERVER);
            host_lookup_ipv4(
                format!(
                    "ipv6_address: 2001:db8::1\nip_address: 192.0.2.42\nip_address: {public}\n"
                )
                .as_bytes(),
            )
        })
        .unwrap();
        let block = render_hosts_block(&hosts_plan(input), HOSTS_BEGIN, HOSTS_END).unwrap();
        assert!(block.contains(&format!("{public}\tchatgpt.com")));
    }

    #[test]
    fn named_subscription_refuses_when_no_public_ipv4_resolves() {
        for output in ["", "ipv6_address: 2001:db8::1\nip_address: 10.77.0.1\n"] {
            let error = subscription_hosts_input(&named_subscription(), "vpn2", |name| {
                assert_eq!(name, SERVER);
                host_lookup_ipv4(output.as_bytes())
            })
            .unwrap_err();
            assert!(error.contains(SERVER));
            assert!(error.contains("resolved to a public IPv4 address; hosts unchanged"));
        }
    }
}

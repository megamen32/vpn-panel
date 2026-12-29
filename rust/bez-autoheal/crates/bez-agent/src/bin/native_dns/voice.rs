//! The DNS controller owns only host routes on its dedicated media utun.
use super::*;
use std::net::Ipv4Addr;
type Hosts = BTreeSet<Ipv4Addr>;

fn interface() -> Result<String> {
    let output = Command::new("/sbin/ifconfig")
        .arg("-a")
        .output()
        .map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&output.stdout);
    let mut name = "";
    for line in text.lines() {
        if !line.starts_with(char::is_whitespace) {
            name = line.split(':').next().unwrap_or_default();
        }
        if line
            .split_whitespace()
            .take(2)
            .eq(["inet", "172.31.255.245"])
            && name
                .strip_prefix("utun")
                .is_some_and(|n| n.parse::<u32>().is_ok())
        {
            return Ok(name.into());
        }
    }
    Err("Smart media tunnel inactive".into())
}

fn route(args: &[&str]) -> Result<String> {
    let result = Command::new("/sbin/route")
        .arg("-n")
        .args(args)
        .output()
        .map_err(|e| e.to_string())?;
    if !result.status.success() {
        return Err("media route operation failed".into());
    }
    Ok(String::from_utf8_lossy(&result.stdout).into_owned())
}

fn change(device: &str, ip: Ipv4Addr, add: bool) -> Result<()> {
    let host = ip.to_string();
    let active = || -> Result<bool> {
        Ok(route(&["get", &host])?
            .lines()
            .any(|s| s.split_whitespace().eq(["interface:", device])))
    };
    if active()? != add {
        route(&[
            if add { "add" } else { "delete" },
            "-host",
            &host,
            "-interface",
            device,
        ])?;
        if active()? != add {
            return Err("media route readback failed".into());
        }
    }
    Ok(())
}

fn replace(
    old: &Hosts,
    new: &Hosts,
    mut set: impl FnMut(Ipv4Addr, bool) -> Result<()>,
    commit: impl FnOnce() -> Result<()>,
) -> Result<()> {
    let result = new
        .iter()
        .try_for_each(|ip| set(*ip, true))
        .and_then(|_| old.difference(new).try_for_each(|ip| set(*ip, false)))
        .and_then(|_| commit());
    if result.is_err() {
        for ip in new.difference(old) {
            let _ = set(*ip, false);
        }
        for ip in old {
            let _ = set(*ip, true);
        }
    }
    result
}

fn lease() -> Result<(Hosts, u64)> {
    let path = support("voice-lease.json");
    if !exists(&path) {
        return Ok(Default::default());
    }
    serde_json::from_value(read_json(&path)?).map_err(|e| e.to_string())
}

pub(super) fn expire(force: bool) -> Result<()> {
    let (old, expires) = lease()?;
    if !old.is_empty() && (force || now() >= expires) {
        if let Ok(device) = interface() {
            for ip in old {
                change(&device, ip, false)?;
            }
        }
        remove(&support("voice-lease.json"))?;
    }
    Ok(())
}

pub(super) fn apply(input: &Value) -> Result<()> {
    let ips: Hosts = bez_core::policy::smart_dns::validated_voice_hosts(&input["ips"])
        .map_err(|e| e.to_string())?
        .into_iter()
        .collect();
    let config = read_json(&support("smart-dns.json"))?;
    if !exists(&support("smart-dns-network.plist"))
        || !config["outbounds"].as_array().is_some_and(|a| {
            a.iter().any(|o| {
                o["tag"] == "voice" && o["server_port"] == input["port"] && input["port"].is_u64()
            })
        })
    {
        return Err("Re-enable Smart DNS with the current helper".into());
    }
    let device = interface()?;
    let (old, _) = lease()?;
    let data = json!([ips, now() + 90]).to_string();
    replace(
        &old,
        &ips,
        |ip, add| change(&device, ip, add),
        || save(&support("voice-lease.json"), data.as_bytes(), 0o600),
    )
}

#[test]
fn rotation_rolls_back_on_readback_or_save_failure() {
    let old = Hosts::from([Ipv4Addr::new(1, 1, 1, 1)]);
    let new = Hosts::from([Ipv4Addr::new(8, 8, 4, 4)]);
    for fail_read in [false, true] {
        let mut live = old.clone();
        assert!(replace(
            &old,
            &new,
            |ip, add| {
                if add {
                    live.insert(ip);
                } else {
                    live.remove(&ip);
                }
                if fail_read && add && new.contains(&ip) {
                    return Err("readback".into());
                }
                Ok(())
            },
            || Err("save".into())
        )
        .is_err());
        assert_eq!(live, old);
    }
}

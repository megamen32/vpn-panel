//! Explicit, bounded local domain repairs. Existing connection mode is preserved.
use super::*;
use bez_platform::policy::site_rules::SiteHost;
use std::collections::BTreeSet;

fn target(value: &str) -> Result<(String, String)> {
    if value.len() > 4096 || value.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("heal expects one public HTTPS URL".into());
    }
    let url = if value.contains("://") {
        value.to_owned()
    } else {
        format!("https://{value}")
    };
    let rest = url
        .strip_prefix("https://")
        .ok_or("heal accepts HTTPS only")?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if let Some((_, port)) = authority.rsplit_once(':') {
        if port != "443" {
            return Err("heal accepts HTTPS port 443 only".into());
        }
    }
    let host = SiteHost::parse(&url)?.as_str().to_owned();
    Ok((host, url.split('#').next().unwrap_or(&url).to_owned()))
}
fn state(root: &Path) -> Result<Value> {
    let value = optional_json(
        &root.join("heal-rules.json"),
        json!({"enabled":false,"rules":[]}),
    )?;
    let rules = value["rules"]
        .as_array()
        .ok_or("invalid local repair rules")?;
    if rules.len() > 25 || !value["enabled"].is_boolean() {
        return Err("invalid local repair state".into());
    }
    for rule in rules {
        let host = rule["host"].as_str().ok_or("invalid repair host")?;
        SiteHost::parse(host)?;
        if rule["route"] != "proxy" || rule["expiresAt"].as_u64().is_none() {
            return Err("invalid repair rule".into());
        }
    }
    Ok(value)
}
fn add_rule(current: &Value, host: &str, now: u64) -> Result<Value> {
    let mut rules = current["rules"]
        .as_array()
        .ok_or("invalid repair state")?
        .iter()
        .filter(|rule| {
            rule["host"] != host
                && rule["expiresAt"]
                    .as_u64()
                    .is_some_and(|expiry| expiry > now)
        })
        .cloned()
        .collect::<Vec<_>>();
    if rules.len() >= 25 {
        return Err("maximum of 25 local repair rules reached".into());
    }
    rules.push(json!({"host":host,"route":"proxy","createdAt":now,"expiresAt":now+86_400,"directFailures":2,"proxySuccesses":0}));
    Ok(json!({"enabled":true,"rules":rules}))
}
fn stamp() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
fn audit(root: &Path, host: &str, outcome: &str) -> Result<()> {
    let path = root.join("heal-audit.log");
    let mut bytes = match read_file(&path, 262_144, false) {
        Ok(bytes) => bytes,
        Err(_) if !path.exists() => Vec::new(),
        Err(error) => return Err(error),
    };
    if bytes.len() > 131_072 {
        let cut = bytes.len() - 131_072;
        let next = bytes[cut..]
            .iter()
            .position(|byte| *byte == b'\n')
            .map(|i| cut + i + 1)
            .unwrap_or(bytes.len());
        bytes = bytes[next..].to_vec();
    }
    bytes.extend_from_slice(format!("{}\t{host}\t{outcome}\n", stamp()).as_bytes());
    atomic_write(&path, &bytes)
}
fn probe(root: &Path, url: &str, proxy: bool) -> bool {
    let mut args = vec![
        "-q",
        "-4",
        "--silent",
        "--connect-timeout",
        "5",
        "--max-time",
        "5",
        "--max-filesize",
        "1048576",
        "--output",
        "/dev/null",
        "--write-out",
        "%{http_code}",
    ];
    let proxy_url;
    if proxy {
        let Ok(d) = DesktopSnapshot::read(root) else {
            return false;
        };
        proxy_url = format!("http://127.0.0.1:{}", d.http_port);
        args.extend(["--noproxy", "", "--proxy", proxy_url.as_str()]);
    } else {
        args.extend(["--noproxy", "*"]);
    }
    args.push(url);
    run(Path::new("/usr/bin/curl"), &args, None, 6)
        .ok()
        .and_then(|r| r.stdout.trim().parse::<u16>().ok())
        .is_some_and(|code| (200..400).contains(&code) || matches!(code, 401 | 403))
}
fn test(root: &Path, value: &str) -> Result<String> {
    let (host, url) = target(value)?;
    let previous = state(root)?;
    let direct = (0..2).filter(|_| probe(root, &url, false)).count();
    if direct > 0 {
        audit(root, &host, &format!("no-change direct={direct}/2"))?;
        return Ok(format!(
            "bez heal: {host}: правило не требуется, прямой путь {direct}/2\n"
        ));
    }
    if !DesktopSnapshot::read(root)?.socks_listening {
        return Err("enable a Bez connection before testing a proxy repair".into());
    }
    check_stop()?;
    let mut next = add_rule(&previous, &host, stamp())?;
    configuration::write_heal_policy(root, &next)?;
    let proxy = (0..2).filter(|_| probe(root, &url, true)).count();
    if proxy == 2 {
        if let Some(rule) = next["rules"]
            .as_array_mut()
            .and_then(|rules| rules.iter_mut().find(|rule| rule["host"] == host))
        {
            rule["proxySuccesses"] = json!(2);
        }
        if let Err(error) = atomic_write(&root.join("heal-rules.json"), &serde_json::to_vec(&next)?)
        {
            configuration::write_heal_policy(root, &previous)?;
            return Err(format!(
                "repair receipt could not be saved; previous policy restored: {error}"
            )
            .into());
        }
        if state(root)? != next {
            return Err("repair receipt readback mismatch".into());
        }
        audit(root, &host, "proxy ttl=86400")?;
        Ok(format!("bez heal: {host} → proxy на 24 часа; HTTPS 2/2\n"))
    } else {
        configuration::write_heal_policy(root, &previous)
            .map_err(|error| format!("repair verification failed; rollback failed: {error}"))?;
        audit(root, &host, &format!("restored direct=0/2 proxy={proxy}/2"))?;
        Ok(format!(
            "bez heal: {host}: proxy {proxy}/2; предыдущие правила восстановлены\n"
        ))
    }
}
fn replay_targets(value: &Value) -> Result<Vec<String>> {
    let entries = value["log"]["entries"]
        .as_array()
        .ok_or("invalid HAR: log.entries is missing")?;
    let mut seen = BTreeSet::new();
    let mut targets = Vec::new();
    for entry in entries {
        if entry["response"]["status"].as_i64() != Some(0) {
            continue;
        }
        let Some(url) = entry["request"]["url"].as_str() else {
            continue;
        };
        if let Ok((host, url)) = target(url) {
            if seen.insert(host) {
                targets.push(url);
            }
            if targets.len() == 25 {
                break;
            }
        }
    }
    Ok(targets)
}
pub(super) fn execute(root: &Path, args: &[&str]) -> Result<String> {
    match args {
        [] | ["status" | "list"] => Ok(format!("{}\n", state(root)?)),
        ["on"] => {
            let mut value = state(root)?;
            value["enabled"] = json!(true);
            if value["rules"]
                .as_array()
                .is_some_and(|rules| !rules.is_empty())
            {
                configuration::write_heal_policy(root, &value)?;
            } else {
                atomic_write(&root.join("heal-rules.json"), &serde_json::to_vec(&value)?)?;
            }
            if state(root)?["enabled"] != true {
                return Err("repair setting readback failed".into());
            }
            Ok("bez heal: включено; используйте test URL или replay HAR\n".into())
        }
        ["off"] => {
            configuration::write_heal_policy(root, &json!({"enabled":false,"rules":[]}))?;
            Ok("bez heal: выключено; временные правила удалены\n".into())
        }
        ["drop", value] => {
            let (host, _) = target(value)?;
            let mut next = state(root)?;
            next["rules"]
                .as_array_mut()
                .ok_or("invalid repair rules")?
                .retain(|rule| rule["host"] != host);
            configuration::write_heal_policy(root, &next)?;
            audit(root, &host, "removed")?;
            Ok(format!("bez heal: правило {host} удалено\n"))
        }
        ["test", url] => test(root, url),
        ["replay", file] => {
            let value: Value =
                serde_json::from_slice(&read_file(Path::new(file), MAX_FILE, false)?)?;
            let urls = replay_targets(&value)?;
            if urls.is_empty() {
                return Ok("bez heal: в HAR нет подходящих неудачных HTTPS запросов\n".into());
            }
            let mut output = String::new();
            for url in urls {
                check_stop()?;
                output.push_str(&test(root, &url)?);
            }
            Ok(output)
        }
        _ => Err("usage: bez heal on|off|status|list|test URL|replay HAR|drop HOST".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn heal_targets_reject_credentials_private_names_and_non_https() {
        for value in [
            "http://example.org/",
            "https://u:p@example.org/",
            "https://example.org:8443/",
            "https://127.0.0.1/",
            "https://device.local/",
            "https://example.org/\n",
        ] {
            assert!(target(value).is_err(), "{value}");
        }
        assert_eq!(
            target("Example.org/path?q=one#fragment").unwrap(),
            (
                "example.org".into(),
                "https://Example.org/path?q=one".into()
            )
        );
    }
    #[test]
    fn replay_deduplicates_only_failed_public_https_hosts() {
        let value = json!({"log":{"entries":[
            {"response":{"status":0},"request":{"url":"https://example.org/path?secret=1"}},
            {"response":{"status":0},"request":{"url":"https://example.org/other"}},
            {"response":{"status":200},"request":{"url":"https://healthy.example.org/"}},
            {"response":{"status":0},"request":{"url":"https://device.local/"}}
        ]}});
        assert_eq!(
            replay_targets(&value).unwrap(),
            vec!["https://example.org/path?secret=1"]
        );
    }
    #[test]
    fn repair_rule_expiry_and_limit_preserve_live_unrelated_rules() {
        let current = json!({"enabled":true,"rules":[{"host":"old.example.org","expiresAt":10},{"host":"keep.example.org","route":"proxy","expiresAt":200}]});
        let next = add_rule(&current, "new.example.org", 100).unwrap();
        assert_eq!(next["rules"].as_array().unwrap().len(), 2);
        assert_eq!(next["rules"][0]["host"], "keep.example.org");
        assert_eq!(next["rules"][1]["expiresAt"], 86500);
        let full = json!({"rules":(0..25).map(|id|json!({"host":format!("h{id}.example.org"),"expiresAt":200})).collect::<Vec<_>>()});
        assert!(add_rule(&full, "new.example.org", 100).is_err());
    }
}

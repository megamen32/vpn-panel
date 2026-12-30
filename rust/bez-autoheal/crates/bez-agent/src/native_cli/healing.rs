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
pub(super) fn state(root: &Path) -> Result<Value> {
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
pub(super) fn stamp() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
pub(super) fn audit(root: &Path, host: &str, outcome: &str) -> Result<()> {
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
/// Where a check of a site goes.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(super) enum Way {
    Direct,
    Engine,
    /// A listener of the engine that always leads to one server.
    Server(u16),
}
/// The HTTP status of the site; `None` when it did not answer.
pub(super) fn reply(root: &Path, url: &str, way: Way) -> Option<u16> {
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
    let proxy = match way {
        Way::Direct => None,
        Way::Engine => {
            let port = DesktopSnapshot::read(root).ok()?.http_port;
            Some(format!("http://127.0.0.1:{port}"))
        }
        Way::Server(port) => Some(format!("socks5h://127.0.0.1:{port}")),
    };
    match &proxy {
        Some(proxy) => args.extend(["--noproxy", "", "--proxy", proxy.as_str()]),
        None => args.extend(["--noproxy", "*"]),
    }
    args.push(url);
    run(Path::new("/usr/bin/curl"), &args, None, 6)
        .ok()
        .and_then(|r| r.stdout.trim().parse::<u16>().ok())
        .filter(|code| *code != 0)
}
/// What proves that a way to a site works.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
#[derive(Clone, Copy)]
pub(super) enum Proof {
    /// A page that a browser can show.
    Page,
    /// Any answer: the first page of an API is often an error 404.
    AnyReply,
}
impl Proof {
    fn accepts(self, code: u16) -> bool {
        match self {
            Self::Page => (200..400).contains(&code) || matches!(code, 401 | 403),
            Self::AnyReply => true,
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum RepairOutcome {
    DirectAvailable { host: String, successes: usize },
    Repaired { host: String, expires_at: u64 },
    ProxyFailed { host: String, successes: usize },
}

fn cli_outcome(outcome: RepairOutcome) -> String {
    match outcome {
        RepairOutcome::DirectAvailable { host, successes } => {
            format!("bezvpn heal: {host}: правило не требуется, прямой путь {successes}/2\n")
        }
        RepairOutcome::Repaired { host, .. } => {
            format!("bezvpn heal: {host} → proxy на 24 часа; HTTPS 2/2\n")
        }
        RepairOutcome::ProxyFailed { host, successes } => {
            format!("bezvpn heal: {host}: proxy {successes}/2; предыдущие правила восстановлены\n")
        }
    }
}

/// Effects are injected so rollback/STOP and successful evidence can be tested
/// without mutating a real route or making network requests.
trait RepairIo {
    fn read_policy(&mut self) -> Result<Value>;
    fn probe(&mut self, proxy: bool) -> bool;
    fn ready(&mut self) -> Result<()>;
    fn verify_route(&mut self, host: &str) -> Result<()>;
    fn write_policy(&mut self, policy: &Value) -> Result<()>;
    fn commit_receipt(&mut self, policy: &Value) -> Result<()>;
    fn rollback_policy(&mut self, policy: &Value) -> Result<()> {
        self.write_policy(policy)
    }
    fn finish(&mut self) -> Result<()> {
        Ok(())
    }
    fn audit(&mut self, host: &str, outcome: &str) -> Result<()>;
}

fn existing_expiry(policy: &Value, host: &str, now: u64) -> Option<u64> {
    (policy["enabled"] == true).then_some(())?;
    policy["rules"].as_array()?.iter().find_map(|rule| {
        (rule["host"] == host && rule["route"] == "proxy")
            .then(|| rule["expiresAt"].as_u64().filter(|expiry| *expiry > now))
            .flatten()
    })
}

fn run_repair(
    io: &mut impl RepairIo,
    host: &str,
    now: u64,
    reuse_existing: bool,
) -> Result<RepairOutcome> {
    let previous = io.read_policy()?;
    if let Some(expires_at) = reuse_existing
        .then(|| existing_expiry(&previous, host, now))
        .flatten()
    {
        // A live Smart DNS rule can affect direct DNS resolution. Reverify its
        // installed proxy route without mislabelling that as a fresh direct test
        // or silently extending the already bounded lifetime.
        io.ready()?;
        io.verify_route(host)?;
        let proxy = (0..2).filter(|_| io.probe(true)).count();
        io.ready()?;
        return Ok(if proxy == 2 {
            RepairOutcome::Repaired {
                host: host.into(),
                expires_at,
            }
        } else {
            RepairOutcome::ProxyFailed {
                host: host.into(),
                successes: proxy,
            }
        });
    }
    let direct = (0..2).filter(|_| io.probe(false)).count();
    if direct > 0 {
        io.audit(host, &format!("no-change direct={direct}/2"))?;
        return Ok(RepairOutcome::DirectAvailable {
            host: host.into(),
            successes: direct,
        });
    }
    io.ready()?;
    let mut next = add_rule(&previous, host, now)?;
    if let Err(error) = io.write_policy(&next) {
        io.rollback_policy(&previous).map_err(|rollback| {
            format!("repair apply failed: {error}; rollback failed: {rollback}")
        })?;
        return Err(format!("repair apply failed; previous policy restored: {error}").into());
    }
    let result = (|| -> Result<RepairOutcome> {
        io.verify_route(host)?;
        let proxy = (0..2).filter(|_| io.probe(true)).count();
        if proxy != 2 {
            return Ok(RepairOutcome::ProxyFailed {
                host: host.into(),
                successes: proxy,
            });
        }
        io.ready()?;
        let rule = next["rules"]
            .as_array_mut()
            .and_then(|rules| rules.iter_mut().find(|rule| rule["host"] == host))
            .ok_or("repair receipt host is missing")?;
        rule["proxySuccesses"] = json!(2);
        let expires_at = rule["expiresAt"]
            .as_u64()
            .ok_or("repair receipt expiry is missing")?;
        io.commit_receipt(&next)?;
        io.audit(host, "proxy ttl=86400")?;
        io.finish()?;
        Ok(RepairOutcome::Repaired {
            host: host.into(),
            expires_at,
        })
    })();
    match result {
        Ok(outcome @ RepairOutcome::Repaired { .. }) => Ok(outcome),
        Ok(outcome @ RepairOutcome::ProxyFailed { successes, .. }) => {
            io.rollback_policy(&previous)
                .map_err(|error| format!("repair verification failed; rollback failed: {error}"))?;
            io.audit(host, &format!("restored direct=0/2 proxy={successes}/2"))?;
            Ok(outcome)
        }
        Ok(_) => unreachable!("only proxy outcomes follow a tentative rule"),
        Err(error) => {
            io.rollback_policy(&previous).map_err(|rollback| {
                format!("repair failed: {error}; rollback failed: {rollback}")
            })?;
            Err(format!("repair failed; previous policy restored: {error}").into())
        }
    }
}

struct LocalRepair<'a> {
    root: &'a Path,
    url: String,
    browser: bool,
    proof: Proof,
    guard: Option<&'a mut dyn FnMut() -> Result<()>>,
    transaction: Option<configuration::HealTransaction>,
}

impl RepairIo for LocalRepair<'_> {
    fn read_policy(&mut self) -> Result<Value> {
        state(self.root)
    }
    fn probe(&mut self, proxy: bool) -> bool {
        let way = if proxy { Way::Engine } else { Way::Direct };
        reply(self.root, &self.url, way).is_some_and(|code| self.proof.accepts(code))
    }
    fn ready(&mut self) -> Result<()> {
        if !DesktopSnapshot::read(self.root)?.socks_listening {
            return Err("enable a BezVPN connection before testing a proxy repair".into());
        }
        check_stop()?;
        if let Some(guard) = self.guard.as_mut() {
            guard()?;
        }
        Ok(())
    }
    fn verify_route(&mut self, host: &str) -> Result<()> {
        if self.browser && configuration::route_check(self.root, host)?["mode"] != "proxy" {
            return Err("browser recovery did not select a verified proxy route".into());
        }
        Ok(())
    }
    fn write_policy(&mut self, policy: &Value) -> Result<()> {
        if self.transaction.is_none() {
            self.transaction = Some(configuration::HealTransaction::begin(self.root)?);
        }
        configuration::write_heal_policy_transaction(
            self.root,
            policy,
            self.transaction
                .as_mut()
                .ok_or("heal transaction missing")?,
        )
        .map(|_| ())
    }
    fn rollback_policy(&mut self, _policy: &Value) -> Result<()> {
        if let Some(transaction) = self.transaction.take() {
            transaction.rollback()?;
        }
        Ok(())
    }
    fn finish(&mut self) -> Result<()> {
        self.transaction
            .as_mut()
            .ok_or("heal transaction missing")?
            .commit()?;
        self.transaction = None;
        Ok(())
    }
    fn commit_receipt(&mut self, policy: &Value) -> Result<()> {
        self.transaction
            .as_mut()
            .ok_or("heal transaction missing")?
            .write_file("heal-rules.json", &serde_json::to_vec(policy)?)?;
        if state(self.root)? != *policy {
            return Err("repair receipt readback mismatch".into());
        }
        Ok(())
    }
    fn audit(&mut self, host: &str, outcome: &str) -> Result<()> {
        audit(self.root, host, outcome)
    }
}

fn test(root: &Path, value: &str) -> Result<String> {
    let (host, url) = target(value)?;
    let mut io = LocalRepair {
        root,
        url,
        browser: false,
        proof: Proof::Page,
        guard: None,
        transaction: None,
    };
    run_repair(&mut io, &host, stamp(), false).map(cli_outcome)
}

pub(super) fn browser_test(
    root: &Path,
    host: &str,
    proof: Proof,
    guard: &mut dyn FnMut() -> Result<()>,
) -> Result<RepairOutcome> {
    let (host, url) = target(host)?;
    let mut io = LocalRepair {
        root,
        url,
        browser: true,
        proof,
        guard: Some(guard),
        transaction: None,
    };
    run_repair(&mut io, &host, stamp(), true)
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
            Ok("bezvpn heal: включено; используйте test URL или replay HAR\n".into())
        }
        ["off"] => {
            configuration::write_heal_policy(root, &json!({"enabled":false,"rules":[]}))?;
            Ok("bezvpn heal: выключено; временные правила удалены\n".into())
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
            Ok(format!("bezvpn heal: правило {host} удалено\n"))
        }
        ["test", url] => test(root, url),
        ["replay", file] => {
            let value: Value =
                serde_json::from_slice(&read_file(Path::new(file), MAX_FILE, false)?)?;
            let urls = replay_targets(&value)?;
            if urls.is_empty() {
                return Ok("bezvpn heal: в HAR нет подходящих неудачных HTTPS запросов\n".into());
            }
            let mut output = String::new();
            for url in urls {
                check_stop()?;
                output.push_str(&test(root, &url)?);
            }
            Ok(output)
        }
        _ => Err("usage: bezvpn heal on|off|status|list|test URL|replay HAR|drop HOST".into()),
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

#[cfg(test)]
mod browser_recovery_tests {
    use super::*;
    use std::collections::VecDeque;

    struct Fake {
        policy: Value,
        probes: VecDeque<bool>,
        writes: Vec<Value>,
        fail_receipt: bool,
        fail_finish: bool,
        ready_calls: usize,
        stop_after_write: bool,
        route_valid: bool,
    }
    impl Fake {
        fn new(probes: &[bool]) -> Self {
            Self {
                policy: json!({"enabled":true,"rules":[]}),
                probes: probes.iter().copied().collect(),
                writes: Vec::new(),
                fail_receipt: false,
                fail_finish: false,
                ready_calls: 0,
                stop_after_write: false,
                route_valid: true,
            }
        }
    }
    impl RepairIo for Fake {
        fn read_policy(&mut self) -> Result<Value> {
            Ok(self.policy.clone())
        }
        fn probe(&mut self, _: bool) -> bool {
            self.probes.pop_front().unwrap()
        }
        fn ready(&mut self) -> Result<()> {
            self.ready_calls += 1;
            if self.stop_after_write && !self.writes.is_empty() {
                Err("STOP".into())
            } else {
                Ok(())
            }
        }
        fn verify_route(&mut self, _: &str) -> Result<()> {
            if self.route_valid {
                Ok(())
            } else {
                Err("protected route".into())
            }
        }
        fn write_policy(&mut self, policy: &Value) -> Result<()> {
            self.writes.push(policy.clone());
            self.policy = policy.clone();
            Ok(())
        }
        fn commit_receipt(&mut self, policy: &Value) -> Result<()> {
            if self.fail_receipt {
                return Err("readback mismatch".into());
            }
            self.policy = policy.clone();
            Ok(())
        }
        fn finish(&mut self) -> Result<()> {
            if self.fail_finish {
                Err("retirement failed".into())
            } else {
                Ok(())
            }
        }
        fn audit(&mut self, _: &str, _: &str) -> Result<()> {
            Ok(())
        }
    }

    #[test]
    fn browser_recovery_needs_two_proxy_successes_after_two_direct_failures() {
        let mut io = Fake::new(&[false, false, true, true]);
        assert_eq!(
            run_repair(&mut io, "example.org", 100, false).unwrap(),
            RepairOutcome::Repaired {
                host: "example.org".into(),
                expires_at: 86_500
            }
        );
        assert_eq!(io.policy["rules"][0]["proxySuccesses"], 2);
        assert_eq!(io.writes.len(), 1);
        let mut direct = Fake::new(&[false, true]);
        assert!(matches!(
            run_repair(&mut direct, "example.org", 100, false).unwrap(),
            RepairOutcome::DirectAvailable { successes: 1, .. }
        ));
        assert!(direct.writes.is_empty());
    }

    #[test]
    fn browser_recovery_rolls_back_partial_proxy_receipt_and_stop_failures() {
        for failure in ["proxy", "receipt", "stop", "route", "finish"] {
            let mut io = Fake::new(if failure == "proxy" {
                &[false, false, true, false]
            } else {
                &[false, false, true, true]
            });
            let previous = io.policy.clone();
            io.fail_receipt = failure == "receipt";
            io.fail_finish = failure == "finish";
            io.stop_after_write = failure == "stop";
            io.route_valid = failure != "route";
            let result = run_repair(&mut io, "example.org", 100, false);
            if failure == "proxy" {
                assert!(matches!(
                    result.unwrap(),
                    RepairOutcome::ProxyFailed { successes: 1, .. }
                ));
            } else {
                assert!(result.is_err(), "{failure}");
            }
            assert_eq!(io.policy, previous, "{failure}");
            assert_eq!(io.writes.len(), 2, "{failure}");
        }
    }

    #[test]
    fn browser_recovery_reuses_verified_live_rule_without_extending_expiry() {
        let mut io = Fake::new(&[true, true]);
        io.policy = json!({"enabled":true,"rules":[{"host":"example.org","route":"proxy","expiresAt":500}]});
        assert_eq!(
            run_repair(&mut io, "example.org", 100, true).unwrap(),
            RepairOutcome::Repaired {
                host: "example.org".into(),
                expires_at: 500
            }
        );
        assert!(io.writes.is_empty());
        assert_eq!(io.policy["rules"][0]["expiresAt"], 500);
    }

    #[test]
    fn browser_recovery_typed_outcome_preserves_existing_cli_text() {
        assert_eq!(
            cli_outcome(RepairOutcome::Repaired {
                host: "example.org".into(),
                expires_at: 86_500
            }),
            "bezvpn heal: example.org → proxy на 24 часа; HTTPS 2/2\n"
        );
        assert!(cli_outcome(RepairOutcome::DirectAvailable {
            host: "example.org".into(),
            successes: 1
        })
        .contains("прямой путь 1/2"));
        assert!(cli_outcome(RepairOutcome::ProxyFailed {
            host: "example.org".into(),
            successes: 0
        })
        .contains("предыдущие правила восстановлены"));
    }
}

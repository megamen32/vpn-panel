//! Moves sites that do not answer directly to the VPN, for every program.
//!
//! One thread learns which sites stall, from the network card or, where only
//! an administrator may read it, from the note of the Smart mode. This one
//! checks them one by one. The decisions are in
//! `bez_core::policy::direct_watch`; the change of the route is the same one
//! that the Chrome extension asks for, with its checks and its way back.
use super::browser;
use super::healing::{self, Proof, Way};
use super::*;
use crate::browser_recovery::{public_hostname, Status};
use bez_core::policy::direct_watch::queue::Outcome;
use std::collections::BTreeSet;

/// Servers asked at once before a site counts as down: some of them are often
/// out of order themselves.
const SERVERS_TO_TRY: usize = 8;

fn outcome(status: Status) -> Outcome {
    match status {
        Status::Repaired => Outcome::Repaired,
        Status::DirectAvailable => Outcome::DirectWorks,
        Status::ProxyFailed => Outcome::SiteDown,
        Status::Unsupported => Outcome::Protected,
        _ => Outcome::Postponed,
    }
}

/// Addresses and names of the VPN servers, with the names they are greeted by.
/// The engine itself connects to them directly: a rule that sent such a
/// connection through the VPN would close the VPN into a ring.
pub(super) fn servers(config: &Value) -> BTreeSet<String> {
    fn walk(value: &Value, found: &mut BTreeSet<String>) {
        match value {
            Value::Object(fields) => fields.iter().for_each(|(key, value)| match value {
                Value::String(text) if ["address", "serverName", "sni"].contains(&key.as_str()) => {
                    let name = text.trim_end_matches('.').to_ascii_lowercase();
                    found.insert(
                        name.parse::<IpAddr>()
                            .map_or(name, |address| address.to_string()),
                    );
                }
                _ => walk(value, found),
            }),
            Value::Array(rows) => rows.iter().for_each(|row| walk(row, found)),
            _ => (),
        }
    }
    let mut found = BTreeSet::new();
    walk(&config["outbounds"], &mut found);
    found
}

/// Listeners of the engine that lead to one VPN server each. The one of the
/// system route is not a VPN.
pub(super) fn server_ports(config: &Value) -> Vec<u16> {
    config["inbounds"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|row| {
            row["listen"] == "127.0.0.1"
                && row["protocol"] == "socks"
                && row["tag"].as_str().is_some_and(|tag| {
                    tag.starts_with("bez-canary-node-")
                        && tag != bez_core::policy::system_route::CANARY
                })
        })
        .filter_map(|row| u16::try_from(row["port"].as_u64()?).ok())
        .collect()
}

/// What the site answers through each server.
pub(super) fn through_servers(root: &Path, url: &str, ports: &[u16]) -> Vec<Option<u16>> {
    std::thread::scope(|scope| {
        ports
            .iter()
            .take(SERVERS_TO_TRY)
            .map(|port| scope.spawn(|| healing::reply(root, url, Way::Server(*port))))
            .collect::<Vec<_>>()
            .into_iter()
            .map(|asked| asked.join().ok().flatten())
            .collect()
    })
}

/// Nothing changes until the site has answered through the VPN: a rule for a
/// site that is down would only restart the engine twice.
fn check(root: &Path, config: &Value, host: &str) -> Result<Outcome> {
    if !browser::may_repair(root, host)? {
        return Ok(Outcome::Protected);
    }
    let ports = server_ports(config);
    let answers = through_servers(root, &format!("https://{host}"), &ports);
    if !answers.is_empty() && answers.iter().all(Option::is_none) {
        healing::audit(root, host, "no-change vpn=0")?;
        return Ok(Outcome::SiteDown);
    }
    browser::repair(root, host, None, Proof::AnyReply).map(|reply| outcome(reply.status()))
}

/// The site as the rules name it, unless it is not a site for the VPN.
fn wanted(config: &Value, host: &str, address: IpAddr) -> Option<String> {
    let servers = servers(config);
    public_hostname(host)
        .filter(|host| !servers.contains(host) && !servers.contains(&address.to_string()))
}

#[cfg(target_os = "macos")]
mod live {
    use super::*;
    use bez_core::policy::direct_watch::{queue::Queue, report, stalls::Stalled};
    use bez_platform::adapters::macos_bpf;
    use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender};
    use std::thread::sleep;

    const LOOK: Duration = Duration::from_secs(5);
    const NOTE: &str = "/Library/Application Support/BezVPN";

    /// The same switch as of the other repairs: `bezvpn heal on|off`.
    fn enabled(root: &Path) -> bool {
        healing::state(root).is_ok_and(|state| state["enabled"] == true) && check_stop().is_ok()
    }

    /// Reads what the administrator's part has found since `place`.
    fn from_note(root: &Path, send: &Sender<Stalled>) {
        let path = Path::new(NOTE).join(report::FILE);
        let mut place = None;
        while enabled(root) {
            if let Ok(note) = optional_json(&path, Value::Null) {
                let (next, found) = report::after(&note, place);
                // A note that appears later is all news.
                place = next.or(Some((0, 0)));
                found.into_iter().for_each(|stalled| {
                    let _ = send.send(stalled);
                });
            }
            sleep(LOOK);
        }
    }

    fn learn(send: Sender<Stalled>) {
        loop {
            sleep(LOOK);
            let Ok(root) = state_dir() else { continue };
            if !enabled(&root) {
                continue;
            }
            let mut looked = Instant::now();
            let mut on = true;
            let result = macos_bpf::watch(
                || {
                    if looked.elapsed() >= LOOK {
                        looked = Instant::now();
                        on = enabled(&root);
                    }
                    on
                },
                |stalled| {
                    let _ = send.send(stalled);
                },
            );
            if result.is_err_and(|error| error.kind() == io::ErrorKind::PermissionDenied) {
                from_note(&root, &send);
            }
        }
    }

    fn config(root: &Path) -> Result<Value> {
        Ok(serde_json::from_slice(&read_file(
            &root.join("config.json"),
            MAX_FILE,
            false,
        )?)?)
    }

    fn repair(receive: Receiver<Stalled>) {
        let started = Instant::now();
        let mut queue = Queue::default();
        loop {
            let now = started.elapsed().as_millis() as u64;
            match receive.recv_timeout(LOOK) {
                Ok(stalled) => queue = queue.add(now, stalled),
                Err(RecvTimeoutError::Timeout) => (),
                Err(RecvTimeoutError::Disconnected) => return,
            }
            let (rest, next) = queue.next(now);
            queue = rest;
            let (Some(stalled), Ok(root)) = (next, state_dir()) else {
                continue;
            };
            let result = config(&root)
                .and_then(
                    |config| match wanted(&config, &stalled.host, stalled.address) {
                        Some(host) => check(&root, &config, &host),
                        None => Ok(Outcome::Protected),
                    },
                )
                .unwrap_or(Outcome::Postponed);
            let now = started.elapsed().as_millis() as u64;
            queue = queue.finished(now, &stalled.host, result);
        }
    }

    pub(crate) fn run() {
        let (send, receive) = channel();
        std::thread::spawn(move || learn(send));
        repair(receive);
    }
}
#[cfg(target_os = "macos")]
pub(crate) use live::run;

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> Value {
        json!({
            "inbounds":[
                {"tag":"socks-in","listen":"127.0.0.1","port":10808,"protocol":"socks"},
                {"tag":"bez-canary-node-bez-system","listen":"127.0.0.1","port":49160,"protocol":"socks"},
                {"tag":"bez-canary-node-de","listen":"127.0.0.1","port":49161,"protocol":"socks"},
                {"tag":"bez-canary-node-open","listen":"0.0.0.0","port":49162,"protocol":"socks"}
            ],
            "outbounds":[
                {"tag":"de","settings":{"vnext":[{"address":"93.184.215.14","port":443}]}},
                {"tag":"us","settings":{"address":"US.example.org."},
                    "streamSettings":{"realitySettings":{"serverName":"mask.example.org"}}},
                {"tag":"direct","protocol":"freedom"}
            ]
        })
    }

    // Protects: the system route is no VPN, so it cannot prove that one helps.
    #[test]
    fn only_listeners_of_vpn_servers_prove_that_the_vpn_opens_a_site() {
        assert_eq!(server_ports(&config()), [49161]);
        assert!(server_ports(&json!({})).is_empty());
    }

    #[test]
    fn connections_of_the_engine_and_names_of_the_home_are_not_sites() {
        let config = config();
        let away = IpAddr::from([8, 8, 4, 4]);
        let server = IpAddr::from([93, 184, 215, 14]);
        assert_eq!(
            wanted(&config, "Site.Example.org", away).as_deref(),
            Some("site.example.org")
        );
        assert_eq!(wanted(&config, "site.example.org", server), None);
        for host in [
            "us.example.org",
            "mask.example.org",
            "printer.local",
            "10.0.0.1",
            "router",
            "a b.org",
        ] {
            assert_eq!(wanted(&config, host, away), None, "{host}");
        }
    }

    #[test]
    fn a_check_that_did_not_happen_is_not_a_verdict() {
        for (status, wanted) in [
            (Status::Repaired, Outcome::Repaired),
            (Status::DirectAvailable, Outcome::DirectWorks),
            (Status::ProxyFailed, Outcome::SiteDown),
            (Status::Unsupported, Outcome::Protected),
            (Status::Busy, Outcome::Postponed),
            (Status::Error, Outcome::Postponed),
            (Status::Disconnected, Outcome::Postponed),
        ] {
            assert_eq!(outcome(status), wanted);
        }
    }

    /// Reads the installed client and opens the sites; changes nothing.
    /// `BEZ_CHECK_SITES=a.org,b.org cargo test -p bez-agent --bin bezvpn
    /// sites_as_this_computer_sees_them -- --ignored --nocapture`
    #[test]
    #[ignore = "reads the installed client and uses the network"]
    fn sites_as_this_computer_sees_them() {
        let root = state_dir().unwrap();
        let bytes = read_file(&root.join("config.json"), MAX_FILE, false).unwrap();
        let config = serde_json::from_slice::<Value>(&bytes).unwrap();
        let ports = server_ports(&config);
        for host in std::env::var("BEZ_CHECK_SITES").unwrap().split(',') {
            let url = format!("https://{host}");
            println!(
                "{host}: may move {:?}, direct {:?}, through servers {:?}",
                browser::may_repair(&root, host),
                healing::reply(&root, &url, Way::Direct),
                through_servers(&root, &url, &ports)
            );
        }
    }
}

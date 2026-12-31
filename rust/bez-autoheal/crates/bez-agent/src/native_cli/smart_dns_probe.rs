//! Evidence for the actual macOS Smart DNS path, not the explicit proxy check.
use bez_domain::routing_profile::{AnswerScope, SyntheticAnswer, SyntheticPath};
use bez_platform::adapters::macos_xray::DNS_SERVICE;
use std::net::Ipv4Addr;

#[cfg(test)]
const MANAGED: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 1);
const HOSTS: [&str; 2] = ["www.youtube.com", "web.telegram.org"];

#[derive(Clone, Debug)]
struct SiteProof {
    host: &'static str,
    status: u16,
    body_bytes: u64,
    peer: Ipv4Addr,
    local_answers: Vec<Ipv4Addr>,
    peer_interface: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct ModeProof {
    system_dns: bool,
    full_vpn_off: bool,
    service_running: bool,
    synthetic_interface: Option<String>,
    managed_interface: Option<String>,
}

fn site_verified(site: &SiteProof, mode: &ModeProof) -> bool {
    let Some(answer) = SyntheticAnswer::classify(site.peer) else {
        return false;
    };
    let interface = match answer {
        SyntheticAnswer::LocalSlot => mode.synthetic_interface.as_deref(),
        SyntheticAnswer::ManagedEdge => mode.managed_interface.as_deref(),
    };
    // A LAN/default route or another tunnel cannot prove our Xray path.
    let owned_tun = interface == Some(site.peer_interface.as_str())
        && interface == mode.synthetic_interface.as_deref();
    (200..300).contains(&site.status)
        && site.body_bytes > 0
        && site.local_answers.contains(&site.peer)
        && owned_tun
        && AnswerScope::TunReachable.accepts_synthetic(answer, SyntheticPath::OwnedTun)
}

fn verified(mode: &ModeProof, sites: &[SiteProof]) -> bool {
    mode.system_dns
        && mode.full_vpn_off
        && mode.service_running
        && sites
            .iter()
            .any(|site| HOSTS.contains(&site.host) && site_verified(site, mode))
}

fn field<'a>(output: &'a str, label: &str) -> Option<&'a str> {
    let mut values = output
        .lines()
        .filter_map(|line| line.trim_start().strip_prefix(label).map(str::trim));
    let value = values.next()?;
    values.next().is_none().then_some(value)
}

fn route_interface(output: &str) -> Option<String> {
    field(output, "interface:")
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
}

fn utun(name: &str) -> bool {
    name.strip_prefix("utun")
        .is_some_and(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit()))
}

fn configured_synthetic_interface(routes: &str) -> Option<String> {
    tunnel_interface(routes, &["198.18/15", "198.18.0/15", "198.18.0.0/15"])
}

fn tunnel_interface(routes: &str, destinations: &[&str]) -> Option<String> {
    let netif = routes.lines().find_map(|line| {
        let columns = line.split_whitespace().collect::<Vec<_>>();
        (columns.first() == Some(&"Destination"))
            .then(|| columns.iter().position(|v| *v == "Netif"))
            .flatten()
    })?;
    let mut matched = routes.lines().filter_map(|line| {
        let fields = line.split_whitespace().collect::<Vec<_>>();
        destinations
            .contains(fields.first()?)
            .then(|| fields.get(netif).copied())
            .flatten()
    });
    let iface = matched.next()?;
    (utun(iface) && matched.next().is_none()).then(|| iface.to_owned())
}

fn smart_peer_interface(output: &str, peer: Ipv4Addr) -> Option<String> {
    let interface = route_interface(output)?;
    let destination = field(output, "destination:")?;
    let prefix = destination == "198.18.0.0" && field(output, "mask:") == Some("255.254.0.0");
    // Active sockets can add cloned host routes. The separate routing-table
    // proof still requires the /15 route and exactly the same tunnel interface.
    let cached_host = destination.parse::<Ipv4Addr>().ok() == Some(peer)
        && matches!(field(output, "mask:"), None | Some("255.255.255.255"));
    let matches_peer = match SyntheticAnswer::classify(peer)? {
        SyntheticAnswer::LocalSlot => prefix || cached_host,
        SyntheticAnswer::ManagedEdge => cached_host,
    };
    (utun(&interface) && matches_peer).then_some(interface)
}

fn output(due: std::time::Instant, command: &str, args: &[&str]) -> super::Result<String> {
    use std::{
        path::Path,
        time::{Duration, Instant},
    };
    let remaining = due.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err("Smart DNS probe deadline expired".into());
    }
    let reply = super::run_with_timeout(
        Path::new(command),
        args,
        None,
        remaining.min(Duration::from_secs(8)),
    )?;
    if reply.status != 0 {
        return Err(format!(
            "Smart DNS probe returned exit {} for {}",
            reply.status, command
        )
        .into());
    }
    Ok(reply.stdout)
}

fn observe_mode(due: std::time::Instant) -> super::Result<ModeProof> {
    let dns = output(due, "/usr/sbin/scutil", &["--dns"])?;
    let route = output(due, "/usr/sbin/netstat", &["-rn", "-f", "inet"])?;
    let default = output(due, "/sbin/route", &["-n", "get", "default"])?;
    let service = output(
        due,
        "/bin/launchctl",
        &["print", &format!("system/{DNS_SERVICE}")],
    )?;
    let running = service
        .lines()
        .find_map(|line| line.trim_start().strip_prefix("state = "))
        .is_some_and(|state| state.trim() == "running");
    Ok(ModeProof {
        system_dns: bez_platform::adapters::macos_smart_dns::system_dns_applied(
            &dns,
            "127.0.0.1",
            28153,
        ),
        full_vpn_off: super::vpn_status()?.running() == Some(false)
            && route_interface(&default).is_some_and(|name| !name.starts_with("utun")),
        service_running: running,
        synthetic_interface: configured_synthetic_interface(&route),
        managed_interface: tunnel_interface(&route, &["203.0.113.1/32"]),
    })
}

fn observe_site(due: std::time::Instant, host: &'static str) -> super::Result<SiteProof> {
    let answers = output(
        due,
        "/usr/bin/dig",
        &[
            "@127.0.0.1",
            "-p",
            "28153",
            "+time=2",
            "+tries=1",
            "+short",
            host,
            "A",
        ],
    )?;
    let local_answers = answers
        .lines()
        .filter_map(|value| value.trim().parse::<Ipv4Addr>().ok())
        .collect();
    let url = format!("https://{host}/");
    let reply = output(
        due,
        "/usr/bin/curl",
        &[
            "-q",
            "-4",
            "--noproxy",
            "*",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--silent",
            "--show-error",
            "--location",
            "--max-redirs",
            "2",
            "--connect-timeout",
            "4",
            "--max-time",
            "7",
            "--output",
            "/dev/null",
            "--write-out",
            "%{http_code} %{size_download} %{remote_ip} %{url_effective}",
            &url,
        ],
    )
    .map_err(|error| format!("{host}: {error}"))?;
    let fields = reply.split_whitespace().collect::<Vec<_>>();
    let [status, bytes, address, final_url] = fields.as_slice() else {
        return Err(format!("{host}: invalid Smart DNS HTTPS receipt").into());
    };
    if !final_url.starts_with(&url) {
        return Err(format!("{host}: HTTPS redirected to a different host").into());
    }
    let peer = address.parse::<Ipv4Addr>()?;
    let observed = output(
        due,
        "/sbin/route",
        &["-n", "get", "-inet", &peer.to_string()],
    )?;
    if SyntheticAnswer::classify(peer).is_none() {
        return Err(format!("{host}: HTTPS bypassed the Smart DNS synthetic path").into());
    }
    Ok(SiteProof {
        host,
        status: status.parse()?,
        body_bytes: bytes.parse()?,
        peer,
        local_answers,
        peer_interface: smart_peer_interface(&observed, peer)
            .ok_or("not a Smart DNS peer route")?,
    })
}

pub(super) fn verify() -> super::Result<String> {
    use std::time::{Duration, Instant};
    if !cfg!(target_os = "macos") {
        return Err("native Smart DNS path verification requires macOS".into());
    }
    let due = Instant::now() + Duration::from_secs(28);
    let before = observe_mode(due)?;
    if !before.system_dns
        || !before.full_vpn_off
        || !before.service_running
        || before.synthetic_interface.is_none()
    {
        return Err("Smart DNS is not the active verified macOS path with full VPN off".into());
    }
    // One timeout must not consume the other site's probe budget.
    let sites = std::thread::scope(|scope| {
        HOSTS
            .map(|host| scope.spawn(move || observe_site(due, host).ok()))
            .into_iter()
            .filter_map(|job| job.join().ok().flatten())
            .collect::<Vec<_>>()
    });
    if before != observe_mode(due)? {
        return Err("Smart DNS path changed during the HTTPS probe".into());
    }
    if !verified(&before, &sites) {
        return Err("Smart DNS HTTPS verification failed for both sites".into());
    }
    let checks = HOSTS.map(|host| {
        let site = sites.iter().find(|site| site.host == host);
        serde_json::json!({
            "host":host, "httpCode":site.map(|s| s.status),
            "syntheticPath":site.is_some_and(|s| site_verified(s, &before)),
        })
    });
    Ok(format!(
        "{}\n",
        serde_json::json!({
            "schema":"bez.smart-dns-path.v1","ok":true,"path":"macos-system-dns","fullVpnOff":true,"checks":checks
        })
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mode() -> ModeProof {
        ModeProof {
            system_dns: true,
            full_vpn_off: true,
            service_running: true,
            synthetic_interface: Some("utun0".into()),
            managed_interface: None,
        }
    }
    fn site(host: &'static str, number: u8) -> SiteProof {
        let peer = Ipv4Addr::new(198, 18, 0, number);
        SiteProof {
            host,
            status: 200,
            body_bytes: 4096,
            peer,
            local_answers: vec![peer],
            peer_interface: "utun0".into(),
        }
    }
    fn sites() -> Vec<SiteProof> {
        vec![site(HOSTS[0], 10), site(HOSTS[1], 11)]
    }

    #[test]
    fn route_receipt_requires_unique_prefix_and_covers_cloned_peer_routes() {
        let routes = "Destination        Gateway            Flags               Netif Expire\n198.18.0/15        172.31.255.249     UGSc                utun0\n";
        assert_eq!(
            configured_synthetic_interface(routes).as_deref(),
            Some("utun0")
        );
        assert!(
            configured_synthetic_interface(&routes.replace("198.18.0/15", "default")).is_none()
        );
        assert!(configured_synthetic_interface(&routes.replace("utun0", "en0")).is_none());
        assert!(configured_synthetic_interface(&format!(
            "{routes}198.18.0/15 172.31.255.249 UGSc utun1\n"
        ))
        .is_none());
        let peer = Ipv4Addr::new(198, 18, 0, 10);
        let prefix = "destination: 198.18.0.0\n       mask: 255.254.0.0\ninterface: utun0\n";
        let live_after_curl = "destination: 198.18.0.10\ninterface: utun0\n";
        assert_eq!(smart_peer_interface(prefix, peer).as_deref(), Some("utun0"));
        assert_eq!(
            smart_peer_interface(live_after_curl, peer).as_deref(),
            Some("utun0")
        );
        assert!(smart_peer_interface(&prefix.replace("255.254.0.0", "0.0.0.0"), peer).is_none());
        assert!(
            smart_peer_interface(&live_after_curl.replace("198.18.0.10", "198.18.0.11"), peer)
                .is_none()
        );
        assert!(smart_peer_interface(&live_after_curl.replace("utun0", "en0"), peer).is_none());
    }

    #[test]
    fn green_proxy_or_direct_https_cannot_pass_smart_dns_confirmation() {
        let mut wrong = sites();
        wrong[0].peer = "142.250.72.142".parse().unwrap();
        wrong[0].peer_interface = "en0".into();
        assert!(!verified(&mode(), &wrong[..1]));
        let mut wrong = sites();
        wrong[0].local_answers.clear();
        assert!(!verified(&mode(), &wrong[..1]));
        let mut wrong = sites();
        wrong[1].peer_interface = "utun8".into();
        assert!(!verified(&mode(), &wrong[1..]));
    }

    #[test]
    fn mac_on_one_complete_witness_is_enough() {
        assert!(verified(&mode(), &sites()[..1]));
    }
    #[test]
    fn requires_dns_and_owned_route_while_full_vpn_is_off() {
        let good = sites();
        assert!(verified(&mode(), &good));
        assert!(verified(&mode(), &good[1..]));
        assert!(!verified(&mode(), &[]));
        let mut failed = good.clone();
        failed[0].status = 503;
        failed[1].body_bytes = 0;
        assert!(!verified(&mode(), &failed));
        let mut stopped = mode();
        stopped.service_running = false;
        assert!(!verified(&stopped, &good));
        let mut changed = mode();
        changed.full_vpn_off = false;
        assert!(!verified(&changed, &good));
        let mut changed = mode();
        changed.system_dns = false;
        assert!(!verified(&changed, &good));
        let mut wrong = good;
        wrong[1].body_bytes = 0;
        assert!(verified(&mode(), &wrong));
    }

    #[test]
    fn mac_on_accepts_the_managed_peer_only_on_its_tunnel() {
        let routes = "Destination Gateway Flags Netif Expire\n198.18.0/15 172.31.255.249 UGSc utun6\n203.0.113.1/32 172.31.255.249 UGSc utun6\n";
        let mut proof = ModeProof {
            synthetic_interface: configured_synthetic_interface(routes),
            managed_interface: tunnel_interface(routes, &["203.0.113.1/32"]),
            ..mode()
        };
        let route = "destination: 203.0.113.1\ninterface: utun6\n";
        assert_eq!(
            smart_peer_interface(route, "203.0.113.1".parse().unwrap()).as_deref(),
            Some("utun6")
        );
        let mut telegram = site(HOSTS[1], 11);
        telegram.peer = MANAGED;
        telegram.local_answers = vec![MANAGED];
        telegram.peer_interface = smart_peer_interface(route, MANAGED).unwrap();
        let mut youtube = site(HOSTS[0], 20);
        youtube.peer_interface = "utun6".into();
        assert!(verified(&proof, &[youtube, telegram.clone()]));
        let lan_peer = SiteProof {
            peer_interface: "en0".into(),
            ..telegram.clone()
        };
        assert!(!verified(&proof, &[lan_peer]));
        let only = std::slice::from_ref(&telegram);
        assert!(verified(&proof, only));
        proof.managed_interface = Some("utun7".into());
        assert!(!verified(&proof, only));
        proof.managed_interface = None;
        assert!(!verified(&proof, only));
        assert!(smart_peer_interface(route, "203.0.113.2".parse().unwrap()).is_none());
    }
}

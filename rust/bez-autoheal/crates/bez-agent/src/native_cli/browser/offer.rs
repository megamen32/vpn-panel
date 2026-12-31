//! Which names of a page the VPN would open. Asks only; nothing is changed
//! before the person agrees.
use super::super::direct_watch::{server_ports, servers, through_servers};
use super::super::healing::{self, Way};
use super::*;
use crate::browser_recovery::StalledName;
use bez_core::policy::direct_watch::doubt::{worth_vpn, Evidence};
use bez_core::policy::site_choice::SiteView;
use std::collections::BTreeSet;

/// Enough to tell a site that is down from a server that is.
const SERVERS: usize = 3;

/// A rule of the person and a way that is already the VPN stay as they are.
/// The servers of the VPN itself are no sites for it.
fn movable(site: &SiteView, servers: &BTreeSet<String>) -> bool {
    site.running
        && site.route == "direct"
        && !site.chosen
        && site.held.is_none()
        && !servers.contains(&site.host)
}

fn worth(root: &Path, name: &StalledName, ports: &[u16]) -> bool {
    let url = format!("https://{}", name.host.as_str());
    let direct_answers = healing::reply(root, &url, Way::Direct).is_some();
    let vpn_answers = (!direct_answers && !ports.is_empty()).then(|| {
        through_servers(root, &url, ports)
            .iter()
            .any(Option::is_some)
    });
    worth_vpn(Evidence {
        ages_ms: &name.ages_ms,
        direct_answers,
        vpn_answers,
    })
}

pub(super) fn offers(root: &Path, names: &[StalledName]) -> Result<Reply> {
    if check_stop().is_err() {
        return Ok(Reply::new(Status::Disabled));
    }
    let hosts = names
        .iter()
        .map(|name| name.host.clone())
        .collect::<Vec<_>>();
    let config = configuration::running_config(root)?;
    let (servers, mut ports) = (servers(&config), server_ports(&config));
    ports.truncate(SERVERS);
    let asked = site::views(root, &hosts)?
        .into_iter()
        .zip(names)
        .filter(|(site, _)| movable(site, &servers))
        .collect::<Vec<_>>();
    let offered = std::thread::scope(|scope| {
        asked
            .iter()
            .map(|(_, name)| scope.spawn(|| worth(root, name, &ports)))
            .collect::<Vec<_>>()
            .into_iter()
            .map(|asked| asked.join().unwrap_or(false))
            .collect::<Vec<_>>()
    });
    let opened = asked
        .into_iter()
        .zip(offered)
        .filter_map(|((_, name), offered)| offered.then(|| name.host.clone()))
        .collect::<Vec<_>>();
    // Asking takes seconds, and the person may have set a rule meanwhile.
    let sites = site::views(root, &opened)?
        .into_iter()
        .filter(|site| movable(site, &servers))
        .collect();
    Ok(Reply::new(Status::Ready).with_sites(sites))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_direct_name_without_a_rule_of_the_person_may_be_offered() {
        let site = SiteView {
            host: "cdn.example.org".into(),
            route: "direct".into(),
            running: true,
            group: None,
            country: None,
            chosen: false,
            held: None,
            exit_confirmed: None,
            countries: Vec::new(),
        };
        let none = BTreeSet::new();
        assert!(movable(&site, &none));
        let servers = BTreeSet::from([site.host.clone()]);
        assert!(!movable(&site, &servers));
        for other in [
            SiteView {
                chosen: true,
                ..site.clone()
            },
            SiteView {
                running: false,
                ..site.clone()
            },
            SiteView {
                route: "proxy".into(),
                ..site.clone()
            },
            SiteView {
                route: "block".into(),
                ..site.clone()
            },
            SiteView {
                held: Some("Claude".into()),
                ..site.clone()
            },
        ] {
            assert!(!movable(&other, &none), "{other:?}");
        }
    }
}

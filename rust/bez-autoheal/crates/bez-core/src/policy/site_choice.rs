//! One site, one choice: what the browser extension may ask and what it is told.
//!
//! A country is stricter than an ordinary group: the site opens from that
//! country or not at all. One group per country holds all such sites, so the
//! choice needs no new kind of routing rule.
use super::exit_country::ExitCountry;
use super::site_rules::{
    domain_in_scope, SiteCountry, SiteEgressGuard, SiteGroup, SiteGroupStrategy, SiteHost,
    SitePolicy, SiteRoute, SiteUnknownEgressAction,
};
use serde::Serialize;

const COUNTRY_GROUP: &str = "only-";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SiteChoice {
    Direct,
    /// Directly although its country is checked. Asked for in so many words:
    /// the site will see the real country, so a slip must not be enough.
    DirectUnguarded,
    Proxy,
    /// Forget the person's choice and follow the recommendations again.
    Default,
    Only(ExitCountry),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChoiceError {
    /// The country of this site belongs to a group; it is changed in the client.
    Held(String),
    NotACountry,
}

fn code(country: ExitCountry) -> &'static str {
    match country {
        ExitCountry::Auto => "auto",
        ExitCountry::De => "de",
        ExitCountry::Fi => "fi",
        ExitCountry::Us => "us",
    }
}
fn country_group_id(country: ExitCountry) -> String {
    format!("{COUNTRY_GROUP}{}", code(country))
}
/// Groups made here vanish with their last site: nothing recommends them.
pub fn is_country_group(id: &str) -> bool {
    ExitCountry::REAL
        .iter()
        .any(|country| country_group_id(*country) == id)
}
fn new_country_group(country: ExitCountry) -> Result<SiteGroup, ChoiceError> {
    Ok(SiteGroup {
        id: country_group_id(country),
        enabled: true,
        routing_tag: None,
        name: format!("Только {}", country.label()),
        domains: Vec::new(),
        country: SiteCountry::parse(code(country)).map_err(|_| ChoiceError::NotACountry)?,
        preferred_countries: None,
        strategy: SiteGroupStrategy::LeastPing,
        selection: None,
        egress_guard: Some(SiteEgressGuard {
            allow_countries: vec![code(country).to_ascii_uppercase()],
            deny_countries: Vec::new(),
            deny_ips: Vec::new(),
            unknown: SiteUnknownEgressAction::Block,
        }),
        check: None,
        max_latency_ms: None,
        min_speed_mbps: None,
    })
}

/// The country chosen for exactly this site.
pub fn chosen_country(policy: &SitePolicy, host: &SiteHost) -> Option<ExitCountry> {
    ExitCountry::REAL.into_iter().find(|country| {
        let id = country_group_id(*country);
        policy
            .groups
            .iter()
            .any(|group| group.id == id && group.domains.contains(host))
    })
}

/// Every site whose route the person chose and that can be taken back.
pub fn own_choices(policy: &SitePolicy, recommended: &SitePolicy) -> Vec<(SiteHost, SiteChoice)> {
    let countries = ExitCountry::REAL.into_iter().flat_map(|country| {
        let id = country_group_id(country);
        policy
            .groups
            .iter()
            .filter(move |group| group.id == id)
            .flat_map(|group| group.domains.iter())
            .map(move |host| (host.clone(), SiteChoice::Only(country)))
    });
    policy
        .sites
        .iter()
        .filter(|(host, route)| recommended.sites.get(host) != Some(route))
        .map(|(host, route)| {
            let choice = match route {
                SiteRoute::Direct => SiteChoice::Direct,
                SiteRoute::Proxy => SiteChoice::Proxy,
            };
            (host.clone(), choice)
        })
        .chain(countries)
        .collect()
}

/// A group that lets this site out only through a checked country. The person
/// can still send the site directly, after a warning; another country is chosen
/// for the group.
pub fn held_by<'a>(policy: &'a SitePolicy, host: &SiteHost) -> Option<&'a SiteGroup> {
    policy
        .groups
        .iter()
        .filter(|group| group.enabled && group.egress_guard.is_some())
        .find(|group| {
            group.domains.iter().any(|domain| {
                domain_in_scope(host, domain) && !(is_country_group(&group.id) && domain == host)
            })
        })
}

/// The policy after the choice. `recommended` is what the site had by default.
pub fn choose(
    policy: &SitePolicy,
    recommended: &SitePolicy,
    host: &SiteHost,
    choice: SiteChoice,
) -> Result<SitePolicy, ChoiceError> {
    let held = held_by(policy, host).map(|group| group.name.clone());
    let guard = held
        .clone()
        .or_else(|| chosen_country(policy, host).map(|country| country.label().to_owned()));
    match (choice, &held, &guard) {
        (SiteChoice::Only(_), Some(name), _) | (SiteChoice::Direct, _, Some(name)) => {
            return Err(ChoiceError::Held(name.clone()));
        }
        _ => {}
    }
    let mut next = policy.clone();
    for group in &mut next.groups {
        if is_country_group(&group.id) {
            group.domains.retain(|domain| domain != host);
        }
    }
    next.sites.remove(host);
    match choice {
        SiteChoice::Direct | SiteChoice::DirectUnguarded => {
            next.sites.insert(host.clone(), SiteRoute::Direct);
        }
        // The group already leads through the VPN and checks the exit.
        SiteChoice::Proxy if held.is_some() => {}
        SiteChoice::Proxy => {
            next.sites.insert(host.clone(), SiteRoute::Proxy);
        }
        SiteChoice::Default => {
            if let Some(route) = recommended.sites.get(host) {
                next.sites.insert(host.clone(), *route);
            }
        }
        SiteChoice::Only(country) => {
            if !country.is_real() {
                return Err(ChoiceError::NotACountry);
            }
            // A site belongs to one group only.
            if let Some(owner) = next
                .groups
                .iter()
                .find(|group| group.domains.contains(host))
            {
                return Err(ChoiceError::Held(owner.name.clone()));
            }
            let id = country_group_id(country);
            if !next.groups.iter().any(|group| group.id == id) {
                next.groups.push(new_country_group(country)?);
            }
            for group in next.groups.iter_mut().filter(|group| group.id == id) {
                group.enabled = true;
                group.domains.push(host.clone());
            }
        }
    }
    next.groups
        .retain(|group| !(is_country_group(&group.id) && group.domains.is_empty()));
    Ok(next)
}

/// One choice for several sites, saved together or not at all.
pub fn choose_all(
    policy: &SitePolicy,
    recommended: &SitePolicy,
    hosts: &[SiteHost],
    choice: SiteChoice,
) -> Result<SitePolicy, ChoiceError> {
    hosts.iter().try_fold(policy.clone(), |next, host| {
        choose(&next, recommended, host, choice)
    })
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Country {
    pub code: &'static str,
    pub label: &'static str,
}
/// Everything the extension shows about one site.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SiteView {
    pub host: String,
    /// `proxy`, `direct`, `block` or `conditional`, from the running rules.
    pub route: String,
    /// The rules describe the traffic only while the client runs.
    pub running: bool,
    pub group: Option<String>,
    pub country: Option<&'static str>,
    /// The choice was made by the person and can be taken back.
    pub chosen: bool,
    /// The group that checks the country of this site on its way through the VPN.
    pub held: Option<String>,
    /// Whether the chosen country has been seen from outside.
    pub exit_confirmed: Option<bool>,
    pub countries: Vec<Country>,
}

/// What the running rules say about the site.
#[derive(Clone, Copy, Debug)]
pub struct CurrentRoute<'a> {
    pub route: &'a str,
    pub group: Option<&'a str>,
    pub running: bool,
}

pub fn site_view(
    policy: &SitePolicy,
    recommended: &SitePolicy,
    host: &SiteHost,
    current: CurrentRoute,
    exits: &[ExitCountry],
    exit_confirmed: impl FnOnce(&str) -> bool,
) -> SiteView {
    let country = chosen_country(policy, host);
    let held = held_by(policy, host);
    let owned = policy
        .groups
        .iter()
        .any(|group| !is_country_group(&group.id) && group.domains.contains(host));
    SiteView {
        host: host.as_str().into(),
        route: current.route.into(),
        running: current.running,
        group: current
            .group
            .filter(|_| country.is_none())
            .map(str::to_owned),
        country: country.map(code),
        chosen: country.is_some() || policy.sites.get(host) != recommended.sites.get(host),
        held: held.map(|group| group.name.clone()),
        exit_confirmed: country.map(|country| exit_confirmed(&country_group_id(country))),
        countries: if owned || held.is_some() {
            Vec::new()
        } else {
            ExitCountry::REAL
                .into_iter()
                .filter(|known| exits.contains(known) || country == Some(*known))
                .map(|known| Country {
                    code: code(known),
                    label: known.label(),
                })
                .collect()
        },
    }
}

#[cfg(test)]
mod tests {
    use super::super::site_rules::{site_host, validate_site_policy};
    use super::*;

    fn host(value: &str) -> SiteHost {
        site_host(value).unwrap()
    }
    fn policy(value: serde_json::Value) -> SitePolicy {
        serde_json::from_value(value).unwrap()
    }
    #[test]
    fn only_the_choices_of_the_person_are_listed() {
        let recommended =
            policy(serde_json::json!({"sites":{"a.org":"proxy","b.org":"proxy"},"groups":[]}));
        let one = after(&recommended, "b.org", SiteChoice::Direct);
        let two = after(&one, "c.org", SiteChoice::Only(ExitCountry::Us));
        assert_eq!(own_choices(&recommended, &recommended), []);
        assert_eq!(
            own_choices(&two, &recommended),
            [
                (host("b.org"), SiteChoice::Direct),
                (host("c.org"), SiteChoice::Only(ExitCountry::Us)),
            ]
        );
    }
    fn after(before: &SitePolicy, site: &str, choice: SiteChoice) -> SitePolicy {
        let next = choose(before, &SitePolicy::default(), &host(site), choice).unwrap();
        validate_site_policy(&next).unwrap();
        next
    }

    #[test]
    fn a_site_has_one_choice_at_a_time_and_none_leaves_a_trace() {
        let us = SiteChoice::Only(ExitCountry::Us);
        let empty = SitePolicy::default();
        let american = after(&empty, "a.org", us);
        assert_eq!(
            chosen_country(&american, &host("a.org")),
            Some(ExitCountry::Us)
        );
        assert_eq!(after(&american, "a.org", us), american);
        let both = after(&american, "b.org", us);
        assert_eq!(both.groups.len(), 1);
        let moved = after(&both, "a.org", SiteChoice::Only(ExitCountry::De));
        assert_eq!(
            chosen_country(&moved, &host("a.org")),
            Some(ExitCountry::De)
        );
        assert_eq!(
            chosen_country(&moved, &host("b.org")),
            Some(ExitCountry::Us)
        );
        let direct = after(&american, "a.org", SiteChoice::DirectUnguarded);
        assert!(direct.groups.is_empty());
        assert_eq!(direct.sites[&host("a.org")], SiteRoute::Direct);
        assert_eq!(after(&direct, "a.org", us), american);
        assert_eq!(after(&american, "a.org", SiteChoice::Default), empty);
        assert_eq!(after(&direct, "a.org", SiteChoice::Default), empty);
    }

    #[test]
    fn a_country_is_a_condition_and_not_a_preference() {
        let next = after(
            &SitePolicy::default(),
            "a.org",
            SiteChoice::Only(ExitCountry::Us),
        );
        let guard = next.groups[0].egress_guard.as_ref().unwrap();
        assert_eq!(guard.allow_countries, ["US"]);
        assert_eq!(guard.unknown, SiteUnknownEgressAction::Block);
    }

    #[test]
    fn a_checked_site_goes_directly_or_back_to_its_group() {
        let none = SitePolicy::default();
        let american = after(&none, "a.org", SiteChoice::Only(ExitCountry::Us));
        for site in ["a.org", "mail.a.org"] {
            // One slip, also among many sites, leaves the check in place.
            let hosts = [host("b.org"), host(site)];
            assert!(choose_all(&american, &none, &hosts, SiteChoice::Direct).is_err());
        }
        let direct = after(&american, "mail.a.org", SiteChoice::DirectUnguarded);
        assert_eq!(direct.sites[&host("mail.a.org")], SiteRoute::Direct);
        assert_eq!(direct.groups, american.groups);
        assert_eq!(after(&direct, "mail.a.org", SiteChoice::Proxy), american);
        assert_eq!(after(&direct, "mail.a.org", SiteChoice::Default), american);
    }

    #[test]
    fn many_sites_get_one_choice() {
        let none = SitePolicy::default();
        let hosts = [host("a.org"), host("b.org")];
        let next = choose_all(&none, &none, &hosts, SiteChoice::Proxy).unwrap();
        assert!(hosts.iter().all(|h| next.sites[h] == SiteRoute::Proxy));
    }

    #[test]
    fn a_country_of_another_group_is_refused() {
        let american = after(
            &SitePolicy::default(),
            "a.org",
            SiteChoice::Only(ExitCountry::Us),
        );
        let refused = choose(
            &american,
            &SitePolicy::default(),
            &host("mail.a.org"),
            SiteChoice::Only(ExitCountry::De),
        );
        assert_eq!(refused, Err(ChoiceError::Held("Только США".into())));

        let grouped = policy(
            serde_json::json!({"sites":{},"groups":[{"id":"ai","name":"AI",
            "domains":["chat.org"],"country":"us","strategy":"leastping"}]}),
        );
        let only = SiteChoice::Only(ExitCountry::De);
        let none = SitePolicy::default();
        assert_eq!(
            choose(&grouped, &none, &host("chat.org"), only),
            Err(ChoiceError::Held("AI".into()))
        );
        // The direct route of one site stands before an ordinary group.
        after(&grouped, "chat.org", SiteChoice::Direct);
        after(&grouped, "files.chat.org", only);
        let auto = SiteChoice::Only(ExitCountry::Auto);
        assert_eq!(
            choose(&none, &none, &host("a.org"), auto),
            Err(ChoiceError::NotACountry)
        );
    }

    #[test]
    fn default_returns_the_recommended_route() {
        let recommended = policy(serde_json::json!({"sites":{"a.org":"proxy"},"groups":[]}));
        let direct = after(&recommended, "a.org", SiteChoice::Direct);
        let back = choose(&direct, &recommended, &host("a.org"), SiteChoice::Default).unwrap();
        assert_eq!(back, recommended);
    }

    #[test]
    fn the_view_offers_only_what_can_be_done() {
        let now = |route| CurrentRoute {
            route,
            group: None,
            running: true,
        };
        let none = SitePolicy::default();
        let exits = [ExitCountry::Us];
        let site = host("a.org");
        let plain = site_view(&none, &none, &site, now("direct"), &exits, |_| false);
        assert!(!plain.chosen && plain.exit_confirmed.is_none());
        assert_eq!(plain.countries.len(), 1);
        let american = after(&none, "a.org", SiteChoice::Only(ExitCountry::Us));
        let view = site_view(&american, &none, &site, now("proxy"), &[], |id| {
            id == "only-us"
        });
        assert_eq!(
            (view.country, view.exit_confirmed),
            (Some("us"), Some(true))
        );
        assert!(view.chosen);
        assert_eq!(view.countries.len(), 1, "the chosen country stays visible");
        let below = site_view(
            &american,
            &none,
            &host("b.a.org"),
            now("proxy"),
            &exits,
            |_| true,
        );
        assert_eq!(below.held.as_deref(), Some("Только США"));
        assert!(below.countries.is_empty() && !below.chosen);
    }
}

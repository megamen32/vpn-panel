//! Which way a check of one server really takes.
//!
//! Every server has a private entrance for checks, and one rule leads from it to
//! that server. Rules are read from the top, so a rule for the site that stands
//! above it takes the check away. All servers then show the numbers of the one
//! already chosen, and nothing else gives that away.

use crate::policy::site_rules::{domain_in_scope, SiteHost};
use serde_json::Value;

pub const ENTRANCE: &str = "bez-canary-node-";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Lane {
    /// The check goes through the server it is named after.
    Own,
    /// Another rule takes it first.
    Taken,
    /// The rules alone do not tell: one of them looks at the address or port.
    Unclear,
}

/// Conditions whose answer for a check of a site over TCP is known.
const DECIDABLE: &[&str] = &[
    "type",
    "ruleTag",
    "outboundTag",
    "balancerTag",
    "inboundTag",
    "network",
    "domain",
];

enum Match {
    Yes,
    No,
    Maybe,
}

fn domain(selector: &str, host: &SiteHost) -> Match {
    let found = |yes| if yes { Match::Yes } else { Match::No };
    if let Some(name) = selector.strip_prefix("full:") {
        return found(name.eq_ignore_ascii_case(host.as_str()));
    }
    match selector.strip_prefix("domain:") {
        Some(name) => found(SiteHost::parse(name).map_or_else(
            // A zone such as "ru" is a rule but not a site.
            |_| host.as_str().ends_with(&format!(".{name}")),
            |name| domain_in_scope(host, &name),
        )),
        None => Match::Maybe,
    }
}

/// A check names the site and not its address. The engine compares addresses
/// only when told to look them up at once; otherwise it does so after no rule
/// has matched, and the rule of the entrance always matches.
fn matches(rule: &Value, entrance: &str, host: &SiteHost, looks_up: bool) -> Match {
    let list = |key: &str| rule[key].as_array().filter(|items| !items.is_empty());
    let has = |items: &Vec<Value>, word: &str| items.iter().any(|item| item == word);
    if list("inboundTag").is_some_and(|tags| !has(tags, entrance)) {
        return Match::No;
    }
    if list("ip").is_some() && !looks_up {
        return Match::No;
    }
    let tcp = |networks: &str| networks.split(',').any(|name| name.trim() == "tcp");
    if rule["network"].as_str().is_some_and(|value| !tcp(value)) {
        return Match::No;
    }
    let mut unsure = rule
        .as_object()
        .is_some_and(|fields| fields.keys().any(|key| !DECIDABLE.contains(&key.as_str())));
    if let Some(selectors) = list("domain") {
        let answers = || {
            selectors
                .iter()
                .filter_map(Value::as_str)
                .map(|value| domain(value, host))
        };
        if !answers().any(|answer| matches!(answer, Match::Yes)) {
            if !answers().any(|answer| matches!(answer, Match::Maybe)) {
                return Match::No;
            }
            unsure = true;
        }
    }
    if unsure {
        Match::Maybe
    } else {
        Match::Yes
    }
}

/// The way of a check of `host` that enters at the entrance of `server`.
pub fn check_lane(config: &Value, server: &str, host: &SiteHost) -> Lane {
    let entrance = format!("{ENTRANCE}{server}");
    let looks_up = config["routing"]["domainStrategy"] == "IPOnDemand";
    let mut unclear = false;
    for rule in config["routing"]["rules"].as_array().into_iter().flatten() {
        let own = rule["outboundTag"] == server;
        match matches(rule, &entrance, host, looks_up) {
            Match::No => {}
            Match::Maybe if own => {}
            Match::Maybe => unclear = true,
            Match::Yes if unclear => return Lane::Unclear,
            Match::Yes if own => return Lane::Own,
            Match::Yes => return Lane::Taken,
        }
    }
    Lane::Unclear
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn host(name: &str) -> SiteHost {
        SiteHost::parse(name).unwrap()
    }
    fn entrance(server: &str) -> Value {
        json!({"ruleTag":format!("{ENTRANCE}{server}"),"type":"field",
            "inboundTag":[format!("{ENTRANCE}{server}")],"outboundTag":server})
    }
    fn guard() -> Value {
        json!({"ruleTag":"bez-egress-guard-claude","type":"field","network":"tcp",
            "domain":["domain:claude.ai"],"balancerTag":"bez-egress-guard-claude"})
    }
    fn config(rules: &[Value]) -> Value {
        json!({"routing":{"rules":rules}})
    }

    /// The rules of a Mac on 30.12.2026, in their order. The rule for the home
    /// network has no name; the guard was put above it and so above the
    /// entrances of all servers but one.
    fn taken_over() -> Value {
        config(&[
            json!({"ruleTag":"bez-api","type":"field","inboundTag":["bez-api"],"outboundTag":"bez-api"}),
            entrance("bez-system"),
            json!({"ruleTag":"bez-egress-guard-claude-udp","type":"field","network":"udp",
                "domain":["domain:claude.ai"],"outboundTag":"bez-egress-block"}),
            json!({"ruleTag":"bez-live-tcp","type":"field","inboundTag":["bez-live-voice"],
                "network":"tcp","port":443,"balancerTag":"bez-egress-guard-claude"}),
            guard(),
            json!({"type":"field","ip":["geoip:private"],"outboundTag":"direct"}),
            json!({"ruleTag":"bez-dns-no-host","type":"field","inboundTag":["bez-dns-tls"],
                "ip":["192.0.2.1/32"],"outboundTag":"block"}),
            json!({"ruleTag":"bez-canary-main","type":"field","inboundTag":["bez-canary-main"],"balancerTag":"main"}),
            entrance("de"),
            entrance("fi"),
        ])
    }

    #[test]
    fn a_site_rule_above_the_entrances_takes_the_checks_of_that_site_only() {
        for server in ["de", "fi"] {
            for site in ["claude.ai", "api.claude.ai"] {
                assert_eq!(check_lane(&taken_over(), server, &host(site)), Lane::Taken);
            }
            assert_eq!(
                check_lane(&taken_over(), server, &host("example.org")),
                Lane::Own
            );
        }
        assert_eq!(
            check_lane(&taken_over(), "bez-system", &host("claude.ai")),
            Lane::Own
        );
        let right = config(&[entrance("de"), entrance("fi"), guard()]);
        assert_eq!(check_lane(&right, "de", &host("claude.ai")), Lane::Own);
    }

    #[test]
    fn rules_for_other_entrances_sites_and_udp_do_not_take_a_check() {
        let udp = json!({"type":"field","network":"udp","domain":["domain:claude.ai"],"outboundTag":"block"});
        let zone = json!({"type":"field","domain":["domain:ru"],"outboundTag":"direct"});
        let rules = config(&[udp, zone, entrance("fi"), guard(), entrance("de")]);
        assert_eq!(check_lane(&rules, "de", &host("example.org")), Lane::Own);
        assert_eq!(check_lane(&rules, "de", &host("ya.ru")), Lane::Taken);
        assert_eq!(check_lane(&rules, "fi", &host("claude.ai")), Lane::Own);
    }

    #[test]
    fn what_the_rules_do_not_tell_is_not_guessed() {
        let by_list = json!({"type":"field","domain":["geosite:openai"],"outboundTag":"direct"});
        let by_address = json!({"type":"field","ip":["geoip:private"],"outboundTag":"direct"});
        let mut looks_up = config(&[by_address, entrance("de")]);
        looks_up["routing"]["domainStrategy"] = json!("IPOnDemand");
        for rules in [config(&[by_list, entrance("de")]), looks_up] {
            assert_eq!(
                check_lane(&rules, "de", &host("example.org")),
                Lane::Unclear
            );
        }
        assert_eq!(
            check_lane(&json!({}), "de", &host("example.org")),
            Lane::Unclear
        );
    }
}

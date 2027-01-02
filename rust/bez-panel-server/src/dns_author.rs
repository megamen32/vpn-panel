//! The rules of one person laid over the common list for a home gateway. The
//! gateway names the person by the ID that others follow; the person's own
//! choice wins at home, except for names the panel always keeps in the VPN.
//! Pure decisions only.
use bez_platform::policy::site_rules::{SiteEgressGuard, SitePolicy, SiteRoute};
use bez_platform::routing::{RoutingCondition, RoutingMatch, RoutingRule, RoutingTarget};

/// The countries a gateway may leave through. It keeps no guard of its own, so
/// a group that forbids one of them stays with the computers.
const GATEWAY_EXITS: [&str; 3] = ["DE", "FI", "US"];

fn at_home(rule: &RoutingRule) -> bool {
    rule.conditions.contains(&RoutingCondition::InternalDns)
}
fn covers(rule: &RoutingRule, name: &str) -> bool {
    let inside = |suffix: &str| {
        name.strip_suffix(suffix)
            .is_some_and(|rest| rest.ends_with('.'))
    };
    match rule.match_kind {
        RoutingMatch::Exact => rule.text == name,
        RoutingMatch::Suffix => rule.text == name || inside(&rule.text),
        RoutingMatch::Set => false,
    }
}
fn allows_every_exit(guard: &SiteEgressGuard) -> bool {
    let is = |list: &[String], code: &str| list.iter().any(|item| item == code);
    GATEWAY_EXITS.iter().all(|code| {
        !is(&guard.deny_countries, code)
            && (guard.allow_countries.is_empty() || is(&guard.allow_countries, code))
    })
}
fn rule(text: &str, match_kind: RoutingMatch, target: RoutingTarget) -> RoutingRule {
    let kind = match match_kind {
        RoutingMatch::Exact => "site",
        _ => "group",
    };
    RoutingRule {
        id: format!("author:{kind}:{text}"),
        text: text.into(),
        match_kind,
        through: vec![target],
        conditions: vec![RoutingCondition::InternalDns],
    }
}

/// What the person asks of a gateway, one rule for a name.
fn wishes(author: &SitePolicy) -> Vec<RoutingRule> {
    let sites = author.sites.iter().map(|(host, route)| {
        let target = match route {
            SiteRoute::Proxy => RoutingTarget::Vpn2,
            SiteRoute::Direct => RoutingTarget::Direct,
        };
        rule(host.as_str(), RoutingMatch::Exact, target)
    });
    let groups = author
        .groups
        .iter()
        .filter(|group| group.enabled)
        .filter(|group| group.egress_guard.as_ref().map_or(true, allows_every_exit))
        .flat_map(|group| {
            let target = match group.country.as_str() {
                "us" => RoutingTarget::Vusa,
                _ => RoutingTarget::Vpn2,
            };
            let hosts = group.domains.iter();
            hosts.map(move |host| rule(host.as_str(), RoutingMatch::Suffix, target))
        });
    let mut names = std::collections::BTreeSet::new();
    sites
        .chain(groups)
        .filter(|wish| names.insert(wish.id.clone()))
        .collect()
}

/// `base` with the wishes of the person. Rules for other networks and for the
/// clients stay as they are: only the choice at home changes.
pub(super) fn overlay(base: &[RoutingRule], author: &SitePolicy) -> Vec<RoutingRule> {
    let always = |wish: &RoutingRule| {
        wish.through == [RoutingTarget::Direct]
            && base
                .iter()
                .any(|rule| rule.id.starts_with("protected:") && covers(rule, &wish.text))
    };
    // A rule that already carries the name may also know its country.
    let carried = |wish: &RoutingRule| {
        wish.through == [RoutingTarget::Vpn2]
            && base.iter().any(|rule| {
                at_home(rule)
                    && rule.text == wish.text
                    && rule.match_kind == wish.match_kind
                    && rule.through.first() != Some(&RoutingTarget::Direct)
            })
    };
    let wanted = wishes(author)
        .into_iter()
        .filter(|wish| !always(wish) && !carried(wish))
        .collect::<Vec<_>>();
    let replaced = |rule: &RoutingRule| {
        wanted.iter().any(|wish| {
            wish.text == rule.text
                && (wish.match_kind == RoutingMatch::Suffix || wish.match_kind == rule.match_kind)
        })
    };
    let kept = base.iter().filter_map(|rule| {
        let mut rule = rule.clone();
        if at_home(&rule) && replaced(&rule) {
            rule.conditions
                .retain(|condition| *condition != RoutingCondition::InternalDns);
        }
        (!rule.conditions.is_empty()).then_some(rule)
    });
    let merged = kept.chain(wanted.iter().cloned()).collect::<Vec<_>>();
    // The panel's Smart desktop profile sends Cline through bez-de as a
    // built-in suffix, not as an author edit. Keep the same home default,
    // without replacing an explicit LAN suffix or exact-name override.
    let cline = (!merged
        .iter()
        .any(|r| at_home(r) && r.match_kind == RoutingMatch::Suffix && covers(r, "cline.bot")))
    .then(|| rule("cline.bot", RoutingMatch::Suffix, RoutingTarget::Vpn2));
    merged.into_iter().chain(cline).collect()
}

#[cfg(test)]
mod tests {
    // Protects: at home the person's own choice wins, everybody else keeps the
    // common list, and nothing that must stay in the VPN leaves it.
    use super::*;
    use serde_json::{json, Value};

    fn base() -> Vec<RoutingRule> {
        serde_json::from_value(json!([
            {"id":"protected:claude.example","text":"claude.example","match":"suffix","through":["vpn2"],"conditions":["externalDns","internalDns","vpn"]},
            {"id":"a","text":"ai.example","match":"suffix","through":["vusa"],"conditions":["internalDns"]},
            {"id":"b","text":"bank.example","match":"exact","through":["vpn2"],"conditions":["internalDns","vpn"]},
            {"id":"c","text":"film.example","match":"suffix","through":["direct"],"conditions":["internalDns"]}
        ]))
        .unwrap()
    }
    fn group(id: &str, domains: Value, country: &str, guard: Value) -> Value {
        json!({"id":id,"name":id,"domains":domains,"country":country,"strategy":"leastping","egressGuard":guard})
    }
    fn laid(sites: Value, groups: Vec<Value>) -> Vec<RoutingRule> {
        let author = serde_json::from_value(json!({"sites":sites,"groups":groups})).unwrap();
        let rules = overlay(&base(), &author);
        bez_platform::routing::normalize_routing_rules(&rules).unwrap()
    }
    fn home(rules: &[RoutingRule], text: &str) -> Vec<(RoutingMatch, RoutingTarget)> {
        let mine = rules
            .iter()
            .filter(|rule| at_home(rule) && rule.text == text);
        mine.map(|rule| (rule.match_kind, rule.through[0]))
            .collect()
    }

    #[test]
    fn desktop_builtin_is_also_carried_by_a_following_gateway() {
        use {RoutingMatch::*, RoutingTarget::*};
        let rules = laid(json!({"api.cline.bot":"direct"}), vec![]);
        assert_eq!(home(&rules, "cline.bot"), [(Suffix, Vpn2)]);
        assert_eq!(home(&rules, "api.cline.bot"), [(Exact, Direct)]);
        let rules = laid(
            json!({}),
            vec![group("cline", json!(["cline.bot"]), "us", Value::Null)],
        );
        assert_eq!(home(&rules, "cline.bot"), [(Suffix, Vusa)]);
    }

    #[test]
    fn the_own_choice_wins_at_home_only() {
        let rules = laid(
            json!({"bank.example":"direct","new.example":"proxy"}),
            vec![group("films", json!(["film.example"]), "auto", Value::Null)],
        );
        use {RoutingMatch::*, RoutingTarget::*};
        assert_eq!(home(&rules, "bank.example"), [(Exact, Direct)]);
        assert_eq!(home(&rules, "new.example"), [(Exact, Vpn2)]);
        assert_eq!(home(&rules, "film.example"), [(Suffix, Vpn2)]);
        // The clients still get the common rule.
        let vpn = rules.iter().find(|rule| rule.id == "b").unwrap();
        assert_eq!(vpn.conditions, [RoutingCondition::Vpn]);
        assert_eq!(vpn.through, [Vpn2]);
    }

    #[test]
    fn protected_names_stay_in_the_vpn_and_known_countries_stay_known() {
        let rules = laid(
            json!({"claude.example":"direct","api.claude.example":"direct","notclaude.example":"direct"}),
            vec![group("ai", json!(["ai.example"]), "auto", Value::Null)],
        );
        use {RoutingMatch::*, RoutingTarget::*};
        assert_eq!(home(&rules, "claude.example"), [(Suffix, Vpn2)]);
        assert_eq!(home(&rules, "api.claude.example"), []);
        assert_eq!(home(&rules, "notclaude.example"), [(Exact, Direct)]);
        assert_eq!(home(&rules, "ai.example"), [(Suffix, Vusa)]);
    }

    #[test]
    fn a_group_that_forbids_an_exit_of_the_gateway_stays_with_the_computers() {
        let guard = |deny: Value| json!({"denyCountries":deny,"unknown":"block"});
        let mut off = group("off", json!(["off.example"]), "auto", Value::Null);
        off["enabled"] = json!(false);
        let rules = laid(
            json!({}),
            vec![
                group("a", json!(["ru.example"]), "us", guard(json!(["RU"]))),
                group("b", json!(["us.example"]), "auto", guard(json!(["US"]))),
                off,
            ],
        );
        use {RoutingMatch::*, RoutingTarget::*};
        assert_eq!(home(&rules, "ru.example"), [(Suffix, Vusa)]);
        assert_eq!(home(&rules, "us.example"), []);
        assert_eq!(home(&rules, "off.example"), []);
    }
}

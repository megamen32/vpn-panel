//! A server that a person picked by hand for one group of sites. The main
//! group is a group like any other. A picked group takes no part in the
//! automatic choice; the others go on. A newer pick replaces the former one.
use super::site_rules::{site_group_preferences, SiteEgressGuard, SitePolicy};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// The group of everything that no other group of sites takes.
pub const MAIN: &str = "main";
const SCHEMA: u32 = 1;

/// The picked server of each group, by the id of the group.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupExits {
    schema: u32,
    groups: BTreeMap<String, String>,
}
impl Default for GroupExits {
    fn default() -> Self {
        Self {
            schema: SCHEMA,
            groups: BTreeMap::new(),
        }
    }
}
impl GroupExits {
    pub fn of(&self, id: &str) -> Option<&str> {
        self.groups.get(id).map(String::as_str)
    }
    /// The same picks with another one for this group; `None` is automatic.
    pub fn with(&self, id: &str, server: Option<&str>) -> Self {
        let mut groups = self.groups.clone();
        match server {
            Some(server) => groups.insert(id.into(), server.into()),
            None => groups.remove(id),
        };
        Self { groups, ..*self }
    }
    /// Earlier versions had one pick for everything. It becomes the pick of
    /// every group, so that changing one of them leaves the others in place.
    pub fn everywhere<'a>(server: &str, ids: impl IntoIterator<Item = &'a str>) -> Self {
        ids.into_iter()
            .fold(Self::default(), |exits, id| exits.with(id, Some(server)))
    }
    /// The picked server of every engine selector. A server that left the
    /// subscription holds nothing: its group is automatic until it is back.
    pub fn in_force<'a>(
        &self,
        policy: &SitePolicy,
        tags: impl IntoIterator<Item = &'a str>,
        exists: impl Fn(&str) -> bool,
    ) -> BTreeMap<String, String> {
        tags.into_iter()
            .filter_map(|tag| Some((tag, self.of(group_id(policy, tag))?)))
            .filter(|(_, server)| exists(server))
            .map(|(tag, server)| (tag.to_owned(), server.to_owned()))
            .collect()
    }
}

/// Which group an engine selector serves.
pub fn group_id<'a>(policy: &'a SitePolicy, tag: &str) -> &'a str {
    site_group_preferences(policy, tag).map_or(MAIN, |group| group.id.as_str())
}

/// Whether the group may leave from this country. An unknown country is not
/// refused here: the guard looks at the real exit before it lets sites through.
pub fn country_allowed(guard: Option<&SiteEgressGuard>, country: Option<&str>) -> bool {
    let Some((guard, country)) = guard.zip(country) else {
        return true;
    };
    let named = |list: &[String]| list.iter().any(|code| code.eq_ignore_ascii_case(country));
    !named(&guard.deny_countries)
        && (guard.allow_countries.is_empty() || named(&guard.allow_countries))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn policy() -> SitePolicy {
        serde_json::from_value(json!({"groups":[
            {"id":"claude","name":"Claude","domains":["claude.ai"],"country":"auto","strategy":"maxspeed"},
            {"id":"ai","name":"AI","domains":["chatgpt.com"],"country":"auto","strategy":"maxspeed",
             "routingTag":"bez-ai-us"}],"sites":{}}))
        .unwrap()
    }

    // Protects: a pick for one group moves neither the main group nor others,
    // and a newer pick replaces the former one at once.
    #[test]
    fn each_group_has_its_own_pick_and_the_newest_one_wins() {
        let policy = policy();
        let tags = ["bez-de", "bez-user-claude", "bez-ai-us"];
        let picked = GroupExits::default()
            .with("claude", Some("us"))
            .with("claude", Some("fi"));
        let force = picked.in_force(&policy, tags, |_| true);
        assert_eq!(
            force,
            BTreeMap::from([("bez-user-claude".into(), "fi".into())])
        );
        let main = picked.with(MAIN, Some("de"));
        let force = main.in_force(&policy, tags, |_| true);
        assert_eq!(force.get("bez-de").map(String::as_str), Some("de"));
        assert_eq!(force.get("bez-ai-us"), None);
        assert_eq!(main.with(MAIN, None), picked);
    }

    #[test]
    fn a_pick_for_everything_becomes_a_pick_of_each_group() {
        let exits = GroupExits::everywhere("fi", [MAIN, "claude", "ai"]).with("ai", Some("de"));
        assert_eq!(exits.of(MAIN), Some("fi"));
        assert_eq!(exits.of("claude"), Some("fi"));
        assert_eq!(exits.of("ai"), Some("de"));
    }

    #[test]
    fn a_vanished_server_holds_nothing_but_is_remembered() {
        let exits = GroupExits::default().with("ai", Some("gone"));
        assert!(exits
            .in_force(&policy(), ["bez-ai-us"], |server| server != "gone")
            .is_empty());
        assert_eq!(exits.of("ai"), Some("gone"));
    }

    #[test]
    fn a_country_rule_of_the_person_stands_above_the_pick() {
        let guard = |allow: &[&str], deny: &[&str]| -> SiteEgressGuard {
            serde_json::from_value(
                json!({"allowCountries":allow,"denyCountries":deny,"unknown":"block"}),
            )
            .unwrap()
        };
        let no_ru = guard(&[], &["RU"]);
        assert!(!country_allowed(Some(&no_ru), Some("ru")));
        assert!(country_allowed(Some(&no_ru), Some("FI")));
        assert!(country_allowed(Some(&no_ru), None));
        assert!(!country_allowed(Some(&guard(&["US"], &["RU"])), Some("FI")));
        assert!(country_allowed(None, Some("RU")));
    }
}

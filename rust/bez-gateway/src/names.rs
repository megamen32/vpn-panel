//! Which sites go through the VPN, taken from the ordered rules of the panel.
use serde_json::Value;
use std::collections::BTreeMap;

/// `domain:` covers the name and everything below it, `full:` only the name.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Name {
    pub host: String,
    pub below: bool,
}
impl Name {
    pub fn parse(selector: &str) -> Option<Self> {
        let (below, host) = match selector.split_once(':') {
            Some(("domain", host)) => (true, host),
            Some(("full", host)) => (false, host),
            _ => return None,
        };
        let valid = !host.is_empty()
            && host.len() < 254
            && host.split('.').all(|label| {
                !label.is_empty()
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            });
        valid.then(|| Self {
            host: host.to_ascii_lowercase(),
            below,
        })
    }
    pub fn selector(&self) -> String {
        format!(
            "{}:{}",
            if self.below { "domain" } else { "full" },
            self.host
        )
    }
    pub fn covers(&self, host: &str) -> bool {
        host == self.host
            || (self.below
                && host
                    .strip_suffix(self.host.as_str())
                    .is_some_and(|rest| rest.ends_with('.')))
    }
}

/// Where each name goes: a group of servers, or `None` for a direct visit.
pub type Sites = BTreeMap<Name, Option<String>>;

fn rows(document: &Value) -> impl Iterator<Item = &Value> {
    document["routing"]["rules"]
        .as_array()
        .into_iter()
        .flatten()
}
fn texts(value: &Value) -> impl Iterator<Item = &str> {
    value
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
}

/// The first rule wins for the same name. Between different names the longer
/// one wins later, so a listed `gemini.google.com` is not lost behind a direct
/// `google.com`. Lists that need geo files (`geosite:`) are not used here.
pub fn sites(policy: &Value) -> Sites {
    rows(policy)
        .flat_map(|rule| {
            let group = rule["balancerTag"].as_str().map(str::to_owned);
            texts(&rule["domain"])
                .filter_map(Name::parse)
                .map(move |name| (name, group.clone()))
        })
        .fold(Sites::new(), |mut sites, (name, group)| {
            sites.entry(name).or_insert(group);
            sites
        })
}

/// Networks for programs on the device itself; home clients never get here.
pub fn networks(policy: &Value) -> Vec<(Vec<String>, String)> {
    rows(policy)
        .filter_map(|rule| {
            let group = rule["balancerTag"].as_str()?.to_owned();
            let list: Vec<_> = texts(&rule["ip"])
                .filter(|ip| !ip.contains(':') || ip.contains("::"))
                .filter(|ip| ip.starts_with(|c: char| c.is_ascii_hexdigit()))
                .map(str::to_owned)
                .collect();
            (!list.is_empty()).then_some((list, group))
        })
        .collect()
}

/// Most specific names first, so that the order alone gives the right answer.
pub fn ordered(sites: &Sites) -> Vec<(&Name, Option<&str>)> {
    let mut list: Vec<_> = sites.iter().map(|(n, g)| (n, g.as_deref())).collect();
    list.sort_by_key(|(n, _)| (n.below, std::cmp::Reverse(n.host.split('.').count())));
    list
}

/// Direct names that live below a name sent through the VPN.
pub fn exceptions(sites: &Sites) -> Vec<&Name> {
    sites
        .iter()
        .filter(|(_, group)| group.is_none())
        .map(|(name, _)| name)
        .filter(|name| {
            sites
                .iter()
                .any(|(other, group)| group.is_some() && other.covers(&name.host))
        })
        .collect()
}

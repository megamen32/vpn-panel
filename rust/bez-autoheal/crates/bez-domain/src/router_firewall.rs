//! Pure reconciliation of captured OpenWrt firewall fields.
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirewallRequest {
    pub dump: String,
    pub required: Vec<Redirect>,
    #[serde(default)]
    pub dns: Option<DnsDiffRequest>,
    #[serde(default)]
    pub policy: Option<PolicyDiffRequest>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PolicyDiffRequest {
    policy_text: String,
    rules_text: String,
    domains: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsDiffRequest {
    current: DnsSettings,
    required: DnsSettings,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DnsSettings {
    noresolv: String,
    server: String,
    confdir: String,
    dhcp_dns: String,
    dhcp_options: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Redirect {
    section: String,
    // Preserve the planner's field priority, not a JSON map's key order.
    fields: Vec<(String, String)>,
}

#[derive(Debug, Serialize)]
pub struct Change {
    section: String,
    field: String,
    from: Option<String>,
    to: String,
}

#[derive(Debug, Serialize)]
pub struct FirewallDiff {
    missing: Vec<String>,
    changed: Vec<Change>,
    #[serde(rename = "settingsChanged", skip_serializing_if = "Option::is_none")]
    settings_changed: Option<Vec<&'static str>>,
    #[serde(rename = "policyChanged", skip_serializing_if = "Option::is_none")]
    policy_changed: Option<bool>,
}

fn is_key(key: &str) -> bool {
    !key.is_empty() && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn parse_field(line: &str) -> Option<(&str, &str, &str)> {
    let line = line.trim_matches(|c: char| (c.is_whitespace() && c != '\u{85}') || c == '\u{feff}');
    let (key, value) = line.strip_prefix("firewall.")?.split_once('=')?;
    let (section, field) = key.split_once('.')?;
    if !is_key(section) || !is_key(field) || value.contains(['\r', '\u{2028}', '\u{2029}']) {
        return None;
    }
    let value = if value.starts_with('\'') && value.ends_with('\'') {
        value
            .get(1..value.len().saturating_sub(1))
            .unwrap_or_default()
    } else {
        value
    };
    Some((section, field, value))
}

fn dns_drift(request: &DnsDiffRequest) -> Vec<&'static str> {
    let DnsDiffRequest { current, required } = request;
    let wanted = format!("6,{}", required.dhcp_dns);
    [
        ("noresolv", current.noresolv != required.noresolv),
        ("server", js_trim(&current.server) != required.server),
        ("confdir", current.confdir != required.confdir),
        (
            "dhcp_option",
            !current
                .dhcp_options
                .iter()
                .any(|option| js_trim(option) == wanted),
        ),
    ]
    .into_iter()
    .filter_map(|(name, changed)| changed.then_some(name))
    .collect()
}

fn js_trim(input: &str) -> &str {
    input.trim_matches(|c: char| (c.is_whitespace() && c as u32 != 0x85) || c as u32 == 0xfeff)
}

fn policy_drift(request: &PolicyDiffRequest) -> bool {
    let rules = request.domains.join("\n");
    let policy = request
        .domains
        .iter()
        .map(|domain| format!("rebind-domain-ok=/{domain}/"))
        .collect::<Vec<_>>()
        .join("\n");
    js_trim(&request.policy_text) != js_trim(&policy)
        || js_trim(&request.rules_text) != js_trim(&rules)
}

pub fn compare(request: &FirewallRequest) -> FirewallDiff {
    let observed = request.dump.split('\n').filter_map(parse_field).fold(
        BTreeMap::<_, BTreeMap<_, _>>::new(),
        |mut acc, (section, field, value)| {
            acc.entry(section).or_default().insert(field, value);
            acc
        },
    );

    FirewallDiff {
        settings_changed: request.dns.as_ref().map(dns_drift),
        policy_changed: request.policy.as_ref().map(policy_drift),
        missing: request
            .required
            .iter()
            .filter(|item| !observed.contains_key(item.section.as_str()))
            .map(|item| item.section.clone())
            .collect(),
        changed: request
            .required
            .iter()
            .filter_map(|item| observed.get(item.section.as_str()).map(|seen| (item, seen)))
            .flat_map(|(item, seen)| {
                item.fields.iter().filter_map(move |(key, value)| {
                    let previous = seen.get(key.as_str()).copied();
                    (previous != Some(value.as_str())).then(|| Change {
                        section: item.section.clone(),
                        field: key.clone(),
                        from: previous.map(str::to_owned),
                        to: value.clone(),
                    })
                })
            })
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn exact_owned_fields_are_compared_in_desired_order() {
        let request: FirewallRequest = serde_json::from_value(json!({
            "dump": "\u{feff}firewall.owned.name='old=policy'\nfirewall.owned.port='bad'\nfirewall.owned.port='443'\nfirewall.unowned.ignore='yes'\nfirewall.malformed-name.dst='ignored'",
            "required": [
                {"section":"owned", "fields":[["name","new"],["port","443"],["src","lan"]]},
                {"section":"missing", "fields":[["name","new"]]}
            ]
        }))
        .expect("fixture");
        assert_eq!(
            serde_json::to_value(compare(&request)).expect("serializable diff"),
            json!({
                "missing": ["missing"],
                "changed": [
                    {"section":"owned","field":"name","from":"old=policy","to":"new"},
                    {"section":"owned","field":"src","from":null,"to":"lan"}
                ]
            })
        );
    }
}

#[cfg(test)]
mod dns_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn only_owned_dns_fields_drift_in_legacy_order() {
        let request: FirewallRequest = serde_json::from_value(json!({
            "dump": "",
            "required": [],
            "dns": {
                "current": {
                    "noresolv": "0", "server": "\u{feff}192.0.2.90 ", "confdir": "/old",
                    "dhcpDns": "192.0.2.1",
                    "dhcpOptions": ["15,example.test", " 6,192.0.2.1\u{feff}"]
                },
                "required": {
                    "noresolv": "1", "server": "192.0.2.90", "confdir": "/new",
                    "dhcpDns": "192.0.2.1", "dhcpOptions": []
                }
            }
        }))
        .expect("fixture");
        assert_eq!(
            compare(&request).settings_changed,
            Some(vec!["noresolv", "confdir"])
        );
    }
}

#[cfg(test)]
mod policy_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn compares_both_policy_files_in_original_order_with_js_trim() {
        for (domains, policy_text, rules_text, expected) in [
            (vec![], "", "\u{feff}\r\n", false),
            (
                vec!["example.test"],
                "\u{feff}rebind-domain-ok=/example.test/\n  ",
                "example.test\r\n",
                false,
            ),
            (
                vec!["example.test"],
                "rebind-domain-ok=/example.test/\n",
                "",
                true,
            ),
            (
                vec!["a", "b"],
                "rebind-domain-ok=/a/\nrebind-domain-ok=/b/\n",
                "b\na",
                true,
            ),
            (vec![], "\u{85}", "", true),
        ] {
            let input = json!({
                "dump": "", "required": [],
                "policy": {"policyText": policy_text, "rulesText": rules_text, "domains": domains}
            });
            let request = serde_json::from_value(input).expect("policy fixture");
            assert_eq!(
                serde_json::to_value(compare(&request)).unwrap()["policyChanged"],
                expected
            );
        }
    }
}

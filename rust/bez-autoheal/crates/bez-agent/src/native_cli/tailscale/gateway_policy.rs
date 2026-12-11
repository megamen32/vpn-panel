//! Canonical server Smart policy, authenticated by the client-policy fetch.
use super::*;
use bez_platform::policy::smart_dns::{DnsScope, RouteTarget, RuleMatch, SmartDnsRule};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

const FILE: &str = "smart-gateway-policy.json";
const LIMIT: u64 = 1_048_576;
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GatewayPolicy {
    schema: u32,
    revision: String,
    // Preserve this typed field order: the server hashes JSON.stringify(rules).
    rules: Vec<SmartDnsRule>,
}
fn hostname(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 253
        && value.is_ascii()
        && value == value.to_ascii_lowercase()
        && value.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}
fn validate(policy: &GatewayPolicy) -> Result<()> {
    if policy.schema != 1
        || policy.revision.len() != 64
        || !policy
            .revision
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        || policy.rules.len() > 4096
    {
        return Err("invalid or oversized canonical Smart gateway policy".into());
    }
    let mut ids = BTreeSet::new();
    for rule in &policy.rules {
        if rule.id.trim().is_empty()
            || rule.id.len() > 512
            || rule.id.chars().any(char::is_control)
            || !ids.insert(&rule.id)
            || rule.through.is_empty()
            || rule.through.len() > 2
            || rule
                .through
                .iter()
                .enumerate()
                .any(|(index, target)| rule.through[..index].contains(target))
            || (rule.through.contains(&RouteTarget::Direct) && rule.through.len() != 1)
            || rule.conditions.is_empty()
            || rule.conditions.len() > 3
            || rule.conditions.iter().collect::<BTreeSet<_>>().len() != rule.conditions.len()
        {
            return Err("invalid canonical Smart gateway rule".into());
        }
        match rule.match_kind {
            RuleMatch::Exact | RuleMatch::Suffix if hostname(&rule.text) => {}
            RuleMatch::Set if rule.conditions == [DnsScope::Vpn] => {
                let selector = rule
                    .text
                    .strip_prefix("geoip:")
                    .or_else(|| rule.text.strip_prefix("geosite:"))
                    .ok_or("invalid canonical Smart set selector")?;
                if selector.is_empty()
                    || selector.len() > 128
                    || !selector
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
                {
                    return Err("invalid canonical Smart set selector".into());
                }
            }
            _ => return Err("invalid canonical Smart gateway domain or scope".into()),
        }
    }
    if bez_platform::runtime_update::hash_bytes(&serde_json::to_vec(&policy.rules)?)
        != policy.revision
    {
        return Err("canonical Smart gateway policy revision mismatch".into());
    }
    Ok(())
}
pub(super) fn sync(root: &Path, value: &Value) -> Result<bool> {
    let Some(rules) = value.get("rules") else {
        return Ok(false);
    };
    let policy = GatewayPolicy {
        schema: 1,
        revision: value["revision"]
            .as_str()
            .ok_or("missing canonical Smart policy revision")?
            .into(),
        rules: serde_json::from_value(rules.clone())?,
    };
    validate(&policy)?;
    let bytes = serde_json::to_vec(&policy)?;
    if bytes.len() as u64 > LIMIT {
        return Err("canonical Smart gateway policy exceeds size limit".into());
    }
    let path = root.join(FILE);
    if path.try_exists()? && read_file(&path, LIMIT, false)? == bytes {
        return Ok(false);
    }
    atomic_write(&path, &bytes)?;
    Ok(true)
}
pub(super) fn domains(root: &Path) -> Result<Vec<String>> {
    let path = root.join(FILE);
    if !path.try_exists()? {
        return Err("smart_gateway_policy_missing: выполните bez policy-sync или передайте явную конфигурацию Tailscale Smart".into());
    }
    let policy: GatewayPolicy = serde_json::from_slice(&read_file(&path, LIMIT, false)?)?;
    validate(&policy)?;
    Ok(policy
        .rules
        .iter()
        .filter(|rule| {
            rule.conditions.contains(&DnsScope::InternalDns)
                && rule.through.first() != Some(&RouteTarget::Direct)
                && matches!(rule.match_kind, RuleMatch::Exact | RuleMatch::Suffix)
        })
        .map(|rule| rule.text.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn payload() -> Value {
        serde_json::from_str(include_str!("fixtures/gateway-policy.json")).unwrap()
    }
    #[test]
    fn gateway_policy_digest_matches_the_javascript_server_fixture() {
        let value = payload();
        let rules: Vec<SmartDnsRule> = serde_json::from_value(value["rules"].clone()).unwrap();
        assert_eq!(
            bez_platform::runtime_update::hash_bytes(&serde_json::to_vec(&rules).unwrap()),
            value["revision"]
        );
    }
    #[test]
    fn gateway_policy_projects_full_server_dns_scope_independent_of_recommendations() {
        let root = super::super::tests::root();
        let mut value = payload();
        value["bezRecommendations"] =
            json!({"revision":"unchanged","groups":[{"id":"disabled","enabled":false}]});
        assert!(sync(&root, &value).unwrap());
        assert_eq!(domains(&root).unwrap(), vec!["claude.ai", "youtube.com"]);
        assert!(!sync(&root, &value).unwrap());
        value["rules"][0]["text"] = json!("instagram.com");
        let rules: Vec<SmartDnsRule> = serde_json::from_value(value["rules"].clone()).unwrap();
        value["revision"] = json!(bez_platform::runtime_update::hash_bytes(
            &serde_json::to_vec(&rules).unwrap()
        ));
        assert!(sync(&root, &value).unwrap());
        assert_eq!(domains(&root).unwrap(), vec!["claude.ai", "instagram.com"]);
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn gateway_policy_rejects_mismatches_and_bad_domains_without_replacing_cached_policy() {
        let root = super::super::tests::root();
        assert!(domains(&root).is_err());
        let value = payload();
        sync(&root, &value).unwrap();
        let original = fs::read(root.join(FILE)).unwrap();
        let mut bad = value.clone();
        bad["revision"] = json!("0".repeat(64));
        assert!(sync(&root, &bad).is_err());
        bad = value.clone();
        bad["rules"][0]["text"] = json!("../../etc/hosts");
        let rules: Vec<SmartDnsRule> = serde_json::from_value(bad["rules"].clone()).unwrap();
        bad["revision"] = json!(bez_platform::runtime_update::hash_bytes(
            &serde_json::to_vec(&rules).unwrap()
        ));
        assert!(sync(&root, &bad).is_err());
        assert_eq!(fs::read(root.join(FILE)).unwrap(), original);
        fs::remove_dir_all(root).unwrap();
    }
}

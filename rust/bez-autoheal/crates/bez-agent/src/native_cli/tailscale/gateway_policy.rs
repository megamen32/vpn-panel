//! Canonical server Smart policy, authenticated by the client-policy fetch.
use super::*;
use bez_platform::policy::smart_dns::{DnsScope, RouteTarget, RuleMatch, SmartDnsRule};
use serde::{de, Deserialize, Deserializer, Serialize};
use std::collections::BTreeSet;

const FILE: &str = "smart-gateway-policy.json";
const LIMIT: u64 = 1_048_576;
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::native_cli) struct GatewayPolicy {
    schema: u32,
    revision: String,
    // Preserve this typed field order: the server hashes JSON.stringify(rules).
    #[serde(deserialize_with = "rule_rows")]
    rules: Vec<SmartDnsRule>,
}
// Other client-policy fields belong to independent consumers. Parse the two
// canonical fields directly from JSON so repeated keys cannot collapse in Value.
#[derive(Deserialize)]
struct ClientPolicy {
    revision: String,
    #[serde(deserialize_with = "rule_rows")]
    rules: Vec<SmartDnsRule>,
}

fn rule_rows<'de, D: Deserializer<'de>>(
    input: D,
) -> std::result::Result<Vec<SmartDnsRule>, D::Error> {
    struct Row(SmartDnsRule);

    impl<'de> Deserialize<'de> for Row {
        fn deserialize<D: Deserializer<'de>>(input: D) -> std::result::Result<Self, D::Error> {
            struct ObjectRow;
            impl<'de> de::Visitor<'de> for ObjectRow {
                type Value = Row;

                fn expecting(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    out.write_str("a canonical Smart DNS rule object")
                }

                fn visit_map<M: de::MapAccess<'de>>(
                    self,
                    map: M,
                ) -> std::result::Result<Row, M::Error> {
                    SmartDnsRule::deserialize(de::value::MapAccessDeserializer::new(map)).map(Row)
                }
            }
            input.deserialize_map(ObjectRow)
        }
    }

    Vec::<Row>::deserialize(input).map(|rows| rows.into_iter().map(|row| row.0).collect())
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
        || !(1..=4096).contains(&policy.rules.len())
    {
        return Err("invalid or oversized canonical Smart gateway policy".into());
    }
    let mut ids = BTreeSet::new();
    for rule in &policy.rules {
        if !(1..=256).contains(&rule.id.len())
            || rule.id.trim() != rule.id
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
                    || !selector.bytes().all(|byte| {
                        byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"_.-".contains(&byte)
                    })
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
pub(in crate::native_cli) fn parse_client_policy(body: &str) -> Result<GatewayPolicy> {
    if body.len() as u64 > LIMIT {
        return Err("client policy exceeds size limit".into());
    }
    if !body.trim_start().starts_with('{') {
        return Err("client policy must be a JSON object".into());
    }
    let ClientPolicy { revision, rules } = serde_json::from_str(body)?;
    let policy = GatewayPolicy {
        schema: 1,
        revision,
        rules,
    };
    validate(&policy)?;
    Ok(policy)
}

/// The caller must have obtained this snapshot from the authenticated panel.
pub(in crate::native_cli) fn save(root: &Path, policy: &GatewayPolicy) -> Result<bool> {
    let bytes = serde_json::to_vec(policy)?;
    if bytes.len() as u64 > LIMIT {
        return Err("canonical Smart gateway policy exceeds size limit".into());
    }
    let path = root.join(FILE);
    if path.try_exists()? && read_file(&path, LIMIT, true)? == bytes {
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
    let bytes = read_file(&path, LIMIT, true)?;
    let policy: GatewayPolicy = serde_json::from_slice(&bytes)?;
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
    fn sync(root: &Path, value: &Value) -> Result<bool> {
        save(root, &parse_client_policy(&value.to_string())?)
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
    fn gateway_policy_preserves_order_and_matching_precedence() {
        use bez_platform::policy::smart_dns::{
            plan_smart_dns_route, PublicEdgeProfile, ResolvedRoute, SmartDnsPolicy, VpnRoute,
        };

        let mut value = payload();
        value["rules"] = json!([
            {"id":"preferred-first","text":"example.test","match":"suffix","through":["vusa","vpn2"],"conditions":["externalDns","internalDns","vpn"]},
            {"id":"same-specificity-second","text":"example.test","match":"suffix","through":["vpn2","vusa"],"conditions":["internalDns","vpn"]},
            {"id":"longer","text":"nested.example.test","match":"suffix","through":["vpn2"],"conditions":["vpn"]},
            {"id":"exception","text":"direct.example.test","match":"exact","through":["direct"],"conditions":["internalDns","vpn"]},
            {"id":"vpn-only","text":"geosite:example-category","match":"set","through":["vpn2"],"conditions":["vpn"]},
            {"id":"public-only","text":"public.example.test","match":"exact","through":["direct"],"conditions":["externalDns"]}
        ]);
        rehash(&mut value);
        let root = super::super::tests::root();
        sync(&root, &value).unwrap();
        let cached: GatewayPolicy =
            serde_json::from_slice(&read_file(&root.join(FILE), LIMIT, true).unwrap()).unwrap();
        assert_eq!(json!(cached.rules), value["rules"]);
        let policy = SmartDnsPolicy {
            rules: cached.rules,
            updated_at: None,
        };
        let tied = plan_smart_dns_route("www.example.test", &policy).unwrap();
        assert_eq!(tied.vpn_route, VpnRoute::Vusa);
        assert_eq!(tied.public_edge_profile, Some(PublicEdgeProfile::Vusa));
        let longer = plan_smart_dns_route("sub.nested.example.test", &policy).unwrap();
        assert_eq!(longer.vpn_route, VpnRoute::Vpn2);
        let exact = plan_smart_dns_route("direct.example.test", &policy).unwrap();
        assert_eq!(exact.vpn_route, VpnRoute::Direct);
        assert_eq!(exact.local_route, ResolvedRoute::Direct);
        assert_eq!(exact.public_route, ResolvedRoute::Proxy);
        fs::remove_dir_all(root).unwrap();
    }

    fn rehash(value: &mut Value) {
        let rules: Vec<SmartDnsRule> = serde_json::from_value(value["rules"].clone()).unwrap();
        value["revision"] = json!(bez_platform::runtime_update::hash_bytes(
            &serde_json::to_vec(&rules).unwrap()
        ));
    }

    #[test]
    fn gateway_policy_rejects_invalid_rows_and_metadata_without_replacing_cached_policy() {
        let root = super::super::tests::root();
        let good = payload();
        sync(&root, &good).unwrap();
        let original = fs::read(root.join(FILE)).unwrap();

        for (field, invalid) in [
            ("id", json!(" internal-youtube")),
            ("id", json!("bad\u{7f}id")),
            ("id", json!("x".repeat(257))),
            ("id", good["rules"][1]["id"].clone()),
            ("text", json!("../../etc/hosts")),
            ("text", json!("example..test")),
            ("through", json!([])),
            ("through", json!(["direct", "vpn2"])),
            ("through", json!(["vpn2", "vpn2"])),
            ("through", json!(["vpN2"])),
            ("conditions", json!([])),
            ("conditions", json!(["internalDns", "internalDns"])),
            ("conditions", json!(["internalDns", "futureScope"])),
            ("conditions", json!(null)),
            ("match", json!("regex")),
            ("match", json!("set")),
            ("futureQualifier", json!(true)),
        ] {
            let mut bad = good.clone();
            bad["rules"][0][field] = invalid.clone();
            // Even a revision consistent with the bad typed rows is not enough.
            if serde_json::from_value::<Vec<SmartDnsRule>>(bad["rules"].clone()).is_ok() {
                rehash(&mut bad);
            }
            assert!(sync(&root, &bad).is_err(), "{field}: {invalid}");
        }
        let mut set_with_dns_scope = good.clone();
        set_with_dns_scope["rules"][5]["conditions"] = json!(["internalDns", "vpn"]);
        rehash(&mut set_with_dns_scope);
        assert!(sync(&root, &set_with_dns_scope).is_err());

        let mut empty = good.clone();
        empty["rules"] = json!([]);
        rehash(&mut empty);
        assert!(sync(&root, &empty).is_err());
        for revision in ["0".repeat(64), "F".repeat(64), "1234".into()] {
            let mut bad = good.clone();
            bad["revision"] = json!(revision);
            assert!(sync(&root, &bad).is_err());
        }
        let raw = good.to_string();
        let duplicate_revision =
            raw.replacen('{', &format!(r#"{{"revision":{},"#, good["revision"]), 1);
        let duplicate_row_key = raw.replacen(
            r#""id":"internal-youtube""#,
            r#""id":"internal-youtube","id":"internal-youtube""#,
            1,
        );
        let mut positional = good.clone();
        let row = &good["rules"][0];
        positional["rules"][0] = json!([
            row["id"],
            row["text"],
            row["match"],
            row["through"],
            row["conditions"]
        ]);
        let oversized = format!("{raw:>width$}", width = LIMIT as usize + 1);
        for bad in [
            duplicate_revision,
            duplicate_row_key,
            positional.to_string(),
            oversized,
            json!({"rules": good["rules"]}).to_string(),
        ] {
            assert!(parse_client_policy(&bad).is_err());
        }
        assert_eq!(fs::read(root.join(FILE)).unwrap(), original);
        assert_eq!(domains(&root).unwrap(), vec!["claude.ai", "youtube.com"]);
        fs::remove_dir_all(root).unwrap();
    }
}

//! Shared saved Smart DNS normalization. Callers provide admitted policy inputs.
use crate::routing_policy::{
    migrate_legacy_smart_dns_policy_to_routing_rules, normalize_routing_rules,
    LegacySmartDnsPolicy, RoutingCondition, RoutingMatch, RoutingRule, RoutingTarget,
};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// Fingerprint the compact UTF-8 normalized rules in their existing wire field order.
pub fn canonical_rules_revision(rules: &[RoutingRule]) -> Result<String, serde_json::Error> {
    let wire = serde_json::to_vec(rules)?;
    Ok(format!("{:x}", Sha256::digest(wire)))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InvalidPolicyRules;

#[derive(Clone, Copy)]
pub struct PolicyNormalizationInputs<'a> {
    pub protected_proxy_suffixes: &'a [&'a str],
    pub openai_lan_suffixes: &'a [&'a str],
    pub openai_lan_domains: &'a [&'a str],
}

fn trim_js(value: &str) -> &str {
    value.trim_matches(|c: char| (c.is_whitespace() && c != '\u{85}') || c == '\u{feff}')
}

fn normalize_source(mut rules: Vec<RoutingRule>) -> Result<Vec<RoutingRule>, InvalidPolicyRules> {
    for rule in &mut rules {
        rule.id = trim_js(&rule.id).to_owned();
        rule.text = trim_js(&rule.text).to_lowercase();
    }
    normalize_routing_rules(&rules).map_err(|_| InvalidPolicyRules)
}

/// Apply the existing editor row checks before any saved-policy defaults or locks.
pub fn normalize_editor_rules(rules: Value) -> Result<Vec<RoutingRule>, InvalidPolicyRules> {
    normalize_source(serde_json::from_value(rules).map_err(|_| InvalidPolicyRules)?)
}

fn source_rules(value: &Value) -> Result<Vec<RoutingRule>, InvalidPolicyRules> {
    let candidate = value.as_object().ok_or(InvalidPolicyRules)?;
    if let Some(rules) = candidate.get("rules").filter(|rules| rules.is_array()) {
        return normalize_editor_rules(rules.clone());
    }
    let mut legacy = candidate.clone();
    // The existing migration ignores both old default-route settings, and
    // treats explicit null group arrays the same as absent arrays.
    legacy.remove("defaultRoute");
    legacy.remove("localDefaultRoute");
    legacy.retain(|_, value| !value.is_null());
    let legacy: LegacySmartDnsPolicy =
        serde_json::from_value(Value::Object(legacy)).map_err(|_| InvalidPolicyRules)?;
    migrate_legacy_smart_dns_policy_to_routing_rules(&legacy).map_err(|_| InvalidPolicyRules)
}

fn matches_suffix(host: &str, suffix: &str) -> bool {
    host == suffix
        || host
            .strip_suffix(suffix)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

fn unique_names(values: &[&str]) -> Vec<String> {
    values.iter().fold(Vec::new(), |mut names, value| {
        let name = trim_js(value).to_lowercase().trim_matches('.').to_owned();
        if !name.is_empty() && !names.contains(&name) {
            names.push(name);
        }
        names
    })
}

fn rule(
    id: String,
    text: String,
    match_kind: RoutingMatch,
    target: RoutingTarget,
    conditions: Vec<RoutingCondition>,
) -> RoutingRule {
    RoutingRule {
        id,
        text,
        match_kind,
        through: vec![target],
        conditions,
    }
}

pub fn normalize_saved(
    value: Value,
    inputs: PolicyNormalizationInputs<'_>,
) -> Result<(Vec<RoutingRule>, Option<String>), InvalidPolicyRules> {
    use RoutingCondition::{ExternalDns, InternalDns, Vpn};
    use RoutingMatch::{Exact, Set, Suffix};
    use RoutingTarget::{Vpn2, Vusa};

    let source = source_rules(&value)?;
    let protected = unique_names(inputs.protected_proxy_suffixes);
    let ai_suffixes = unique_names(inputs.openai_lan_suffixes);
    let ai_domains = unique_names(inputs.openai_lan_domains);
    if protected.is_empty() || ai_suffixes.is_empty() {
        return Err(InvalidPolicyRules);
    }
    let protected_rows = protected.iter().map(|name| {
        rule(
            format!("protected:{name}"),
            name.clone(),
            Suffix,
            Vpn2,
            vec![ExternalDns, InternalDns, Vpn],
        )
    });
    let retained = source.into_iter().filter(|row| {
        !row.id.starts_with("protected:")
            && (row.through.first() == Some(&Vpn2)
                || !protected.iter().any(|name| matches_suffix(&row.text, name)))
    });
    let scoped = protected_rows.chain(retained).filter_map(|mut row| {
        if row.id.starts_with("openai-us:") {
            return None;
        }
        if row.match_kind != Set
            && row.conditions.contains(&InternalDns)
            && (ai_domains.contains(&row.text)
                || ai_suffixes
                    .iter()
                    .any(|name| matches_suffix(&row.text, name)))
        {
            row.conditions.retain(|condition| *condition != InternalDns);
            if row.conditions.is_empty() {
                row.conditions.push(InternalDns);
                row.through = vec![Vusa];
            }
        }
        Some(row)
    });
    let ai_rows = [
        ("suffix", Suffix, &ai_suffixes),
        ("exact", Exact, &ai_domains),
    ]
    .into_iter()
    .flat_map(|(label, kind, names)| {
        names.iter().map(move |name| {
            rule(
                format!("openai-us:{label}:{name}"),
                name.clone(),
                kind,
                Vusa,
                vec![InternalDns],
            )
        })
    });
    let rules = normalize_source(ai_rows.chain(scoped).collect())?;
    Ok((rules, value["updatedAt"].as_str().map(str::to_owned)))
}

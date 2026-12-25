//! Canonical validation of the persisted service routing projection.
//! The caller owns filesystem access and writes; this module handles only bytes
//! already decoded to a JSON value, and returns a canonical value or an error.
use super::{lexical_compare, normalized_domain};
use serde_json::{json, Map, Value};
use std::collections::BTreeSet;

type Object = Map<String, Value>;

fn record<'a>(value: &'a Value, field: &str) -> Result<&'a Object, String> {
    value
        .as_object()
        .ok_or_else(|| format!("{field} must be an object"))
}

fn exact_keys(
    object: &Object,
    required: &[&str],
    optional: &[&str],
    field: &str,
) -> Result<(), String> {
    if required.iter().any(|key| !object.contains_key(*key))
        || object
            .keys()
            .any(|key| !required.contains(&key.as_str()) && !optional.contains(&key.as_str()))
    {
        return Err(format!("{field} contains unexpected or missing fields"));
    }
    Ok(())
}

fn js_whitespace(character: char) -> bool {
    matches!(
        character,
        '\u{0009}'..='\u{000d}' | '\u{0020}' | '\u{00a0}' | '\u{1680}' |
        '\u{2000}'..='\u{200a}' | '\u{2028}' | '\u{2029}' | '\u{202f}' |
        '\u{205f}' | '\u{3000}' | '\u{feff}'
    )
}

fn canonical_string<'a>(value: Option<&'a Value>, field: &str) -> Result<&'a str, String> {
    value
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty() && !value.chars().any(js_whitespace))
        .ok_or_else(|| format!("{field} must be a canonical non-empty string"))
}

fn canonical_service_id<'a>(value: Option<&'a Value>, field: &str) -> Result<&'a str, String> {
    let name = canonical_string(value, field)?;
    if !name.split('-').all(|segment| {
        !segment.is_empty()
            && segment
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
    }) {
        return Err(format!("{field} must be a canonical service ID"));
    }
    Ok(name)
}

fn canonical_domain<'a>(value: Option<&'a Value>, field: &str) -> Result<&'a str, String> {
    let name = canonical_string(value, field)?;
    if !normalized_domain(name) {
        return Err(format!("{field} must be a canonical domain name"));
    }
    Ok(name)
}

fn diagnostic_value(value: Option<&Value>) -> String {
    match value {
        None => "undefined".to_owned(),
        Some(Value::String(text)) => text.clone(),
        Some(Value::Object(_)) => "[object Object]".to_owned(),
        Some(Value::Array(values)) => values
            .iter()
            .map(|value| {
                if value.is_null() {
                    String::new()
                } else {
                    diagnostic_value(Some(value))
                }
            })
            .collect::<Vec<_>>()
            .join(","),
        Some(value) => value.to_string(),
    }
}

#[derive(Clone, Copy)]
enum Scope {
    Lan,
    External,
}

impl Scope {
    fn label(self) -> &'static str {
        match self {
            Self::Lan => "LAN",
            Self::External => "external",
        }
    }
}

#[derive(Clone, Copy)]
enum Route<'a> {
    Direct,
    LanProxy {
        target_id: &'a str,
        balancer_tag: &'a str,
    },
    ExternalProxy {
        target_id: &'a str,
        profile_id: &'a str,
    },
}

impl Route<'_> {
    fn json(self) -> Value {
        match self {
            Self::Direct => json!({ "kind": "direct" }),
            Self::LanProxy {
                target_id,
                balancer_tag,
            } => json!({ "kind": "proxy", "targetId": target_id, "balancerTag": balancer_tag }),
            Self::ExternalProxy {
                target_id,
                profile_id,
            } => json!({ "kind": "proxy", "targetId": target_id, "profileId": profile_id }),
        }
    }
}

fn route<'a>(
    value: &'a Value,
    scope: Scope,
    service_id: &str,
    domain: &str,
) -> Result<Route<'a>, String> {
    let label = scope.label();
    let identity = format!("{service_id}/{domain}");
    let field = format!("{label} route for {identity}");
    let value = record(value, &field)?;
    match value.get("kind").and_then(Value::as_str) {
        Some("direct") => {
            exact_keys(value, &["kind"], &[], &field)?;
            return Ok(Route::Direct);
        }
        Some("proxy") => {}
        _ => return Err(format!("malformed {label} route: {identity}")),
    }
    match scope {
        Scope::Lan => exact_keys(value, &["kind", "targetId", "balancerTag"], &[], &field)?,
        Scope::External => exact_keys(value, &["kind", "targetId"], &["profileId"], &field)?,
    }
    let target_id = canonical_string(
        value.get("targetId"),
        &format!("{label} targetId for {identity}"),
    )?;
    match scope {
        Scope::Lan => {
            let balancer_tag = canonical_string(
                value.get("balancerTag"),
                &format!("LAN balancerTag for {identity}"),
            )?;
            Ok(Route::LanProxy {
                target_id,
                balancer_tag,
            })
        }
        Scope::External => match value.get("profileId").and_then(Value::as_str) {
            Some(profile_id @ ("public" | "vusa")) => Ok(Route::ExternalProxy {
                target_id,
                profile_id,
            }),
            _ => Err(format!(
                "unsupported proxy profile {}: {identity}",
                diagnostic_value(value.get("profileId"))
            )),
        },
    }
}

struct ProjectionDomain<'a> {
    service_id: &'a str,
    match_kind: &'a str,
    domain: &'a str,
    lan: Option<Route<'a>>,
    external: Option<Route<'a>>,
}

impl ProjectionDomain<'_> {
    fn json(&self) -> Value {
        let scope = |name, value: Option<Route<'_>>| value.map(|route| (name, route.json()));
        Value::Object(
            [
                Some(("serviceId", json!(self.service_id))),
                Some(("match", json!(self.match_kind))),
                Some(("domain", json!(self.domain))),
                scope("lan", self.lan),
                scope("external", self.external),
            ]
            .into_iter()
            .flatten()
            .map(|(key, value)| (key.to_owned(), value))
            .collect(),
        )
    }
}

fn domain_entry<'a>(
    value: &'a Value,
    index: usize,
    seen: &BTreeSet<(&str, &str)>,
) -> Result<ProjectionDomain<'a>, String> {
    let field = format!("projection.domains[{index}]");
    let entry = record(value, &field)?;
    exact_keys(
        entry,
        &["serviceId", "match", "domain"],
        &["lan", "external"],
        &field,
    )?;
    let service_id = canonical_service_id(entry.get("serviceId"), &format!("{field}.serviceId"))?;
    let match_kind = match entry.get("match").and_then(Value::as_str) {
        Some(kind @ ("exact" | "suffix")) => kind,
        _ => return Err(format!("invalid projection match for {service_id}")),
    };
    let domain = canonical_domain(entry.get("domain"), &format!("{field}.domain"))?;
    let identity = format!("{service_id}/{domain}");
    if seen.contains(&(match_kind, domain)) {
        return Err(format!("duplicate projected domain: {identity}"));
    }
    let lan = entry
        .get("lan")
        .map(|value| route(value, Scope::Lan, service_id, domain))
        .transpose()?;
    let external = entry
        .get("external")
        .map(|value| route(value, Scope::External, service_id, domain))
        .transpose()?;
    if lan.is_none() && external.is_none() {
        return Err(format!("projected domain has no route: {identity}"));
    }
    if matches!(lan, Some(Route::LanProxy { .. })) && match_kind == "exact" {
        return Err(format!("exact LAN proxy is not representable: {identity}"));
    }
    if let Some(Route::ExternalProxy { target_id, .. }) = external {
        match lan {
            None => return Err(format!("external-only proxy must be deferred: {identity}")),
            Some(Route::LanProxy {
                target_id: lan_target,
                ..
            }) if lan_target == target_id => {}
            _ => {
                return Err(format!(
                    "combined LAN and external proxy targets differ: {identity}"
                ))
            }
        }
    }
    if matches!(external, Some(Route::Direct)) && matches!(lan, Some(Route::LanProxy { .. })) {
        return Err(format!(
            "LAN proxy with external direct is not representable: {identity}"
        ));
    }
    Ok(ProjectionDomain {
        service_id,
        match_kind,
        domain,
        lan,
        external,
    })
}

struct ValidatedProjection<'a> {
    revision: &'a str,
    edge: &'a str,
    domains: Vec<ProjectionDomain<'a>>,
}

impl ValidatedProjection<'_> {
    fn json(&self) -> Value {
        json!({
            "schemaVersion": 1, "sourceCatalogRevision": self.revision, "activePublicDnsEdgeId": self.edge,
            "domains": self.domains.iter().map(ProjectionDomain::json).collect::<Vec<_>>(),
        })
    }

    fn lan_rules(&self) -> Vec<Value> {
        self.domains
            .iter()
            .filter_map(|entry| match entry.lan {
                Some(Route::LanProxy { balancer_tag, .. }) => Some(json!({
                    "domainRule": format!("domain:{}", entry.domain),
                    "balancerTag": balancer_tag,
                })),
                _ => None,
            })
            .collect()
    }
}

fn canonical_projection(value: &Value) -> Result<ValidatedProjection<'_>, String> {
    let root = record(value, "active service catalog projection")?;
    exact_keys(
        root,
        &[
            "schemaVersion",
            "sourceCatalogRevision",
            "activePublicDnsEdgeId",
            "domains",
        ],
        &[],
        "projection",
    )?;
    if root.get("schemaVersion").and_then(Value::as_f64) != Some(1.0) {
        return Err("unsupported active projection schemaVersion".to_owned());
    }
    let revision = canonical_string(root.get("sourceCatalogRevision"), "sourceCatalogRevision")?;
    let edge = canonical_string(root.get("activePublicDnsEdgeId"), "activePublicDnsEdgeId")?;
    let values = root
        .get("domains")
        .and_then(Value::as_array)
        .ok_or("projection.domains must be an array")?;
    let mut seen = BTreeSet::new();
    let mut domains = Vec::new();
    for (index, value) in values.iter().enumerate() {
        let domain = domain_entry(value, index, &seen)?;
        seen.insert((domain.match_kind, domain.domain));
        domains.push(domain);
    }
    domains.sort_by(|left, right| {
        left.match_kind
            .cmp(right.match_kind)
            .then_with(|| {
                if left.match_kind == "suffix" {
                    right.domain.len().cmp(&left.domain.len())
                } else {
                    std::cmp::Ordering::Equal
                }
            })
            .then_with(|| lexical_compare(left.domain, right.domain))
            .then_with(|| lexical_compare(left.service_id, right.service_id))
    });
    Ok(ValidatedProjection {
        revision,
        edge,
        domains,
    })
}

pub fn validate_projection(value: &Value) -> Result<Value, String> {
    Ok(canonical_projection(value)?.json())
}

/// Lower only validated LAN proxy rules in canonical match order.
pub fn project_lan_rules(value: &Value) -> Result<Value, String> {
    let canonical = canonical_projection(value)?;
    Ok(json!({ "projection": canonical.json(), "lanRules": canonical.lan_rules() }))
}

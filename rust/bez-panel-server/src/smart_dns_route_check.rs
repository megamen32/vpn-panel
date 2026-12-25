//! Pure legacy Smart DNS check DTO, not a routing owner or network probe.
use bez_domain::routing_policy::{
    RoutingCondition as Scope, RoutingMatch as Match, RoutingRule, RoutingTarget as Target,
};
use serde_json::{json, Value};

const MISSING_QUERY: &str = r#"[
  {
    "expected": "string",
    "code": "invalid_type",
    "path": [
      "url"
    ],
    "message": "Invalid input: expected string, received undefined"
  }
]"#;
const EMPTY_QUERY: &str = r#"[
  {
    "origin": "string",
    "code": "too_small",
    "minimum": 1,
    "inclusive": true,
    "path": [
      "url"
    ],
    "message": "Too small: expected string to have >=1 characters"
  }
]"#;
const REPEATED_QUERY: &str = r#"[
  {
    "expected": "string",
    "code": "invalid_type",
    "path": [
      "url"
    ],
    "message": "Invalid input: expected string, received array"
  }
]"#;
/// Fastify's repeated query becomes an array and the Node Zod string schema
/// rejects it; unrelated keys are stripped. Error text is the legacy DTO.
pub fn parse_query(query: Option<&str>) -> Result<String, &'static str> {
    let mut values = url::form_urlencoded::parse(query.unwrap_or_default().as_bytes())
        .filter(|(key, _)| key == "url")
        .map(|(_, value)| value.into_owned());
    let first = values.next().ok_or(MISSING_QUERY)?;
    if values.next().is_some() {
        return Err(REPEATED_QUERY);
    }
    if first.is_empty() {
        return Err(EMPTY_QUERY);
    }
    Ok(first)
}
fn trim_js(value: &str) -> &str {
    value.trim_matches(|c:char|matches!(c,'\u{0009}'..='\u{000d}'|' '|'\u{00a0}'|'\u{1680}'|'\u{2000}'..='\u{200a}'|'\u{2028}'|'\u{2029}'|'\u{202f}'|'\u{205f}'|'\u{3000}'|'\u{feff}'))
}
fn normalize_host(value: &str) -> String {
    trim_js(value).to_lowercase().trim_matches('.').to_owned()
}
fn host_from_input(input: &str) -> Result<String, &'static str> {
    let raw = trim_js(input);
    if raw.is_empty() {
        return Err("empty input");
    }
    let parsed = if raw.contains("://") {
        url::Url::parse(raw)
    } else {
        url::Url::parse(&format!("https://{raw}"))
    };
    let host = match parsed {
        Ok(value) => normalize_host(value.host_str().unwrap_or_default()),
        Err(_) => normalize_host(
            raw.split(['/', '?', '#'])
                .next()
                .filter(|v| !v.is_empty())
                .unwrap_or(raw),
        ),
    };
    if host.is_empty() {
        Err("cannot parse host")
    } else {
        Ok(host)
    }
}
fn matches(rule: &RoutingRule, host: &str) -> bool {
    match rule.match_kind {
        Match::Exact => rule.text == host,
        Match::Suffix => {
            host == rule.text
                || host
                    .strip_suffix(rule.text.as_str())
                    .is_some_and(|head| head.ends_with('.'))
        }
        Match::Set => false,
    }
}
fn score(rule: &RoutingRule) -> usize {
    usize::from(rule.match_kind == Match::Exact) * 10_000 + rule.text.encode_utf16().count()
}
fn best<'a>(
    rules: impl IntoIterator<Item = &'a RoutingRule>,
    host: &str,
    scope: Scope,
) -> Option<&'a RoutingRule> {
    rules
        .into_iter()
        .filter(|rule| rule.conditions.contains(&scope) && matches(rule, host))
        .fold(None, |best: Option<&RoutingRule>, candidate| match best {
            Some(previous) if score(previous) >= score(candidate) => Some(previous),
            _ => Some(candidate),
        })
}
pub fn check_route(input: &str, rules: &[RoutingRule]) -> Result<Value, &'static str> {
    let host = host_from_input(input)?;
    let dns: Vec<_> = rules
        .iter()
        .filter(|r| {
            matches(r, &host)
                && (r.conditions.contains(&Scope::InternalDns)
                    || r.conditions.contains(&Scope::ExternalDns))
        })
        .collect();
    let local = best(dns.iter().copied(), &host, Scope::InternalDns);
    let public = best(dns.iter().copied(), &host, Scope::ExternalDns);
    let vpn = best(rules, &host, Scope::Vpn);
    let local_route = if local
        .and_then(|r| r.through.first())
        .is_some_and(|target| *target != Target::Direct)
    {
        "proxy"
    } else {
        "direct"
    };
    let public_route = if let Some(rule) = public {
        if rule.through.first() == Some(&Target::Direct) {
            "direct"
        } else {
            "proxy"
        }
    } else if dns.iter().any(|rule| !rule.id.starts_with("openai-us:")) {
        "direct"
    } else {
        "proxy"
    };
    let edge = if public_route == "proxy" {
        Some(
            if public.and_then(|r| r.through.first()) == Some(&Target::Vusa) {
                "vusa"
            } else {
                "public"
            },
        )
    } else {
        None
    };
    let vpn_route = vpn
        .and_then(|rule| rule.through.first())
        .map(|r| r.as_str())
        .unwrap_or("unknown");
    let primary = public.or(local).or(vpn);
    let reason = match primary.map(|r| r.match_kind) {
        Some(Match::Exact) => "routing rule exact",
        Some(Match::Suffix) => "routing rule suffix",
        Some(Match::Set) => "routing rule set",
        None => "runtime profile default",
    };
    let route = if edge == Some("vusa") {
        "vusa-proxy"
    } else if local_route == "proxy" && public_route == "direct" {
        "local-proxy"
    } else {
        public_route
    };
    let geo = rules
        .iter()
        .filter(|r| r.match_kind == Match::Set && r.conditions.contains(&Scope::Vpn))
        .map(|r| r.text.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    let vpn_matched = vpn
        .map(|r| r.text.as_str())
        .or_else(|| (!geo.is_empty()).then_some(geo.as_str()));
    Ok(
        json!({"input":input,"host":host,"route":route,"localRoute":local_route,
       "publicRoute":public_route,"publicEdgeProfile":edge,"reason":reason,
       "matched":primary.map(|r|r.text.as_str()),"vpnRoute":vpn_route,"vpnMatched":vpn_matched,
       "dimensions":{"internalDns":local_route,"externalDns":public_route,"lan":local_route,"vpn":vpn_route}}),
    )
}

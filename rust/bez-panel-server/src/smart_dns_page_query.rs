//! Pure legacy page query and notice semantics. Unknown query keys have no
//! influence on the canonical policy or any owner operation.
use crate::smart_dns_route_check::check_route;
use bez_domain::routing_policy::RoutingRule;
use serde_json::Value;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmartDnsPageQuery {
    pub check: Option<String>,
    pub edge_message: Option<String>,
    pub edge_error: Option<String>,
}
pub fn parse_page_query(raw: Option<&str>) -> Result<SmartDnsPageQuery, String> {
    let names = ["check", "edgeMessage", "edgeError"];
    let mut fields: [Option<String>; 3] = [None, None, None];
    let mut repeated = [false; 3];
    for (key, value) in url::form_urlencoded::parse(raw.unwrap_or_default().as_bytes()) {
        if let Some(i) = names.iter().position(|name| *name == key.as_ref()) {
            repeated[i] |= fields[i].replace(value.into_owned()).is_some();
        }
    }
    let errors=names.iter().zip(repeated).filter(|(_,twice)|*twice).map(|(key,_)|format!(
        "  {{\n    \"expected\": \"string\",\n    \"code\": \"invalid_type\",\n    \"path\": [\n      \"{key}\"\n    ],\n    \"message\": \"Invalid input: expected string, received array\"\n  }}"
    )).collect::<Vec<_>>();
    if !errors.is_empty() {
        return Err(format!("[\n{}\n]", errors.join(",\n")));
    }
    let [check, edge_message, edge_error] = fields;
    Ok(SmartDnsPageQuery {
        check,
        edge_message,
        edge_error,
    })
}
fn blank(value: &str) -> bool {
    value.trim_matches(|c:char|matches!(c,'\u{0009}'..='\u{000d}'|' '|'\u{00a0}'|'\u{1680}'|'\u{2000}'..='\u{200a}'|'\u{2028}'|'\u{2029}'|'\u{202f}'|'\u{205f}'|'\u{3000}'|'\u{feff}')).is_empty()
}
pub fn page_notices(
    query: &SmartDnsPageQuery,
    rules: &[RoutingRule],
) -> (Option<Value>, Option<String>) {
    let Some(input) = query.check.as_deref().filter(|value| !blank(value)) else {
        return (None, None);
    };
    match check_route(input, rules) {
        Ok(value) => (Some(value), None),
        Err(error) => (None, Some(error.to_owned())),
    }
}

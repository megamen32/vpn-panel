//! Pure projection of canonical panel routing rules into OpenWrt's managed list.
use serde::Deserialize;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Request {
    schema_version: u32,
    rules: Vec<Rule>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    text: String,
    #[serde(rename = "match")]
    match_kind: Match,
    through: Vec<Target>,
    conditions: Vec<Condition>,
}

#[derive(Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Match {
    Exact,
    Suffix,
    Set,
}

#[derive(Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Target {
    Direct,
    Vpn2,
    Vusa,
}

#[derive(Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
enum Condition {
    ExternalDns,
    InternalDns,
    Vpn,
}

pub fn render(request: &Request) -> Result<String, &'static str> {
    if request.schema_version != 1 {
        return Err("unsupported OpenWrt DNS rule schema version");
    }
    let items = request
        .rules
        .iter()
        .filter_map(|rule| {
            let Some(first) = rule.through.first() else {
                return Some(Err("OpenWrt DNS rule has no target"));
            };
            if rule.conditions.is_empty()
                || (rule.through.contains(&Target::Direct) && rule.through.len() != 1)
            {
                return Some(Err("invalid OpenWrt DNS rule conditions or targets"));
            }
            if rule.match_kind == Match::Set
                || *first == Target::Direct
                || !rule.conditions.contains(&Condition::InternalDns)
            {
                return None;
            }
            if rule.text.is_empty()
                || rule.text.chars().any(|c| {
                    c.is_whitespace() || c.is_control() || matches!(c, '/' | ':' | '?' | '#')
                })
            {
                return Some(Err("invalid OpenWrt DNS domain"));
            }
            Some(Ok(rule.text.as_str()))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let mut sorted = items;
    // The existing panel projection uses JavaScript sort() (UTF-16 code units).
    sorted.sort_unstable_by(|left, right| left.encode_utf16().cmp(right.encode_utf16()));
    sorted.dedup();
    Ok(format!("{}\n", sorted.join("\n")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_javascript_sort_order_for_unicode_selectors() {
        let request: Request = serde_json::from_str(
            r#"{"schemaVersion":1,"rules":[
              {"text":"\uE000.example","match":"exact","through":["vusa"],"conditions":["internalDns"]},
              {"text":"🚀.example","match":"suffix","through":["vpn2"],"conditions":["internalDns"]}]}"#,
        )
        .unwrap();
        assert_eq!(render(&request).unwrap(), "🚀.example\n\u{e000}.example\n");
    }
}

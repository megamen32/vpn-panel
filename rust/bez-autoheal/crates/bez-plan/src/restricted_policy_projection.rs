use serde_json::{json, Value};

const INVALID: &str = "expected validated restricted service route, ID and domain list";

fn valid_domain(domain: &str) -> bool {
    let alnum = |ch: u8| ch.is_ascii_lowercase() || ch.is_ascii_digit();
    domain.len() <= 253
        && domain.contains('.')
        && domain.split('.').all(|label| {
            let bytes = label.as_bytes();
            bytes.len() <= 63
                && bytes.first().copied().is_some_and(alnum)
                && bytes.last().copied().is_some_and(alnum)
                && bytes.iter().all(|&ch| alnum(ch) || ch == b'-')
        })
}

pub fn project(input: &Value) -> Result<Vec<Value>, &'static str> {
    input.as_array().ok_or(INVALID)?.iter().try_fold(Vec::new(), |mut rules, service| {
        let through = match service["route"].as_str() {
            Some("vusa-proxy") => "vusa",
            Some("local-proxy" | "proxy") => "vpn2",
            Some("monitor") => return Ok(rules),
            _ => return Err(INVALID),
        };
        let id = service["id"].as_str().filter(|id| !id.is_empty()).ok_or(INVALID)?;
        let domains = service["domains"].as_array().filter(|domains| !domains.is_empty()).ok_or(INVALID)?;
        for domain in domains {
            let domain = domain.as_str().filter(|domain| valid_domain(domain)).ok_or(INVALID)?;
            rules.push(json!({
                "id": format!("restricted:{id}:{domain}"), "text": domain,
                "match": "suffix", "through": [through], "conditions": ["externalDns", "internalDns", "vpn"]
            }));
        }
        Ok(rules)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_order_and_monitor_absence_are_explicit() {
        let plans = project(&json!([
            {"id":"a","route":"local-proxy","domains":["test.example","next.example"]},
            {"id":"m","route":"monitor","domains":["ignore.example"]},
            {"id":"b","route":"vusa-proxy","domains":["another.example"]},
            {"id":"c","route":"proxy","domains":["local.example"]}
        ]))
        .unwrap();
        assert_eq!(
            plans
                .iter()
                .map(|plan| plan["text"].as_str().unwrap())
                .collect::<Vec<_>>(),
            [
                "test.example",
                "next.example",
                "another.example",
                "local.example"
            ]
        );
        assert_eq!(
            plans
                .iter()
                .map(|plan| plan["through"][0].as_str().unwrap())
                .collect::<Vec<_>>(),
            ["vpn2", "vpn2", "vusa", "vpn2"]
        );
        assert!(
            project(&json!([{"id":"d", "route":"unknown", "domains":["test.example"]}])).is_err()
        );
        for invalid in ["bad..example", "-bad.example", "EXAMPLE.COM", "nodots"] {
            assert!(project(&json!([{"id":"d", "route":"proxy", "domains":[invalid]}])).is_err());
        }
    }
}

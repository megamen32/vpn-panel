use serde_json::Value;
use std::io::{self, Read};

fn optional_field(input: &Value, key: &str) -> io::Result<bool> {
    input[key].as_bool().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected policy field presence",
        )
    })
}

fn project(input: &Value) -> io::Result<Vec<&'static str>> {
    let optional = ["defaultRoute", "localDefaultRoute", "sync"];
    if input.as_object().map(|object| object.len()) != Some(optional.len()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected three policy field flags",
        ));
    }
    optional
        .into_iter()
        .try_fold(vec!["rules", "policyRevision"], |mut fields, key| {
            if optional_field(input, key)? {
                fields.push(key);
            }
            Ok(fields)
        })
}

pub fn execute(args: &[String], input: impl Read) -> Result<String, Box<dyn std::error::Error>> {
    const MAX_BYTES: u64 = 256;
    if args != ["--json"] {
        return Err("expected smartdns-policy-projection --json".into());
    }
    let mut bytes = Vec::new();
    input.take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err("policy field presence exceeds 256 bytes".into());
    }
    Ok(serde_json::to_string(&project(&serde_json::from_slice(
        &bytes,
    )?)?)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn stable_owned_order_for_every_optional_combination() {
        for mask in 0..8 {
            let input = json!({
                "defaultRoute": mask & 1 != 0,
                "localDefaultRoute": mask & 2 != 0,
                "sync": mask & 4 != 0,
            });
            let expected: Vec<_> = ["rules", "policyRevision"]
                .into_iter()
                .chain(
                    ["defaultRoute", "localDefaultRoute", "sync"]
                        .into_iter()
                        .enumerate()
                        .filter_map(|(bit, key)| (mask & (1 << bit) != 0).then_some(key)),
                )
                .collect();
            assert_eq!(project(&input).unwrap(), expected);
        }
    }

    #[test]
    fn rejects_values_and_extra_members_instead_of_projecting_them() {
        assert!(
            project(&json!({"defaultRoute": null, "localDefaultRoute": true, "sync": false}))
                .is_err()
        );
        assert!(
            project(&json!({"edgeAuth": true, "localDefaultRoute": true, "sync": false})).is_err()
        );
        assert!(execute(&["--json".into()], &[b' '; 257][..]).is_err());
    }
}

//! Compare advertisement snapshots without normalizing away duplicates.
use serde_json::Value;
use std::io::{self, Read};

const MAX_INPUT_BYTES: usize = 64 * 1024;
const MAX_ROUTES: usize = 1024;

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn routes(value: &Value) -> io::Result<Vec<&str>> {
    let mut list = value
        .as_array()
        .filter(|list| list.len() <= MAX_ROUTES)
        .ok_or_else(|| invalid("invalid Tailscale recovery route list"))?
        .iter()
        .map(|route| {
            route
                .as_str()
                .ok_or_else(|| invalid("invalid Tailscale recovery route"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    list.sort_unstable();
    Ok(list)
}

fn permits(input: &Value) -> io::Result<bool> {
    let actual = routes(&input["observed"])?;
    let allowed = input["permitted"]
        .as_array()
        .filter(|items| items.len() <= 2)
        .ok_or_else(|| invalid("invalid Tailscale recovery alternatives"))?;
    let allowed = allowed.iter().map(routes).collect::<Result<Vec<_>, _>>()?;
    Ok(allowed.contains(&actual))
}

pub fn execute(flags: &[String], reader: impl Read) -> Result<String, Box<dyn std::error::Error>> {
    if flags != ["--json"] {
        return Err(invalid("expected tailscale-recovery-routes --json").into());
    }
    let mut buffer = Vec::new();
    reader
        .take((MAX_INPUT_BYTES + 1) as u64)
        .read_to_end(&mut buffer)?;
    if buffer.len() > MAX_INPUT_BYTES {
        return Err(invalid("Tailscale recovery route input exceeds byte limit").into());
    }
    Ok(format!("{}\n", permits(&serde_json::from_slice(&buffer)?)?))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn exact_route_multiset_and_pending_restore_alternatives() {
        for (observed, permitted, expected) in [
            (json!(["b", "a"]), json!([["a", "b"]]), true),
            (json!(["b", "b", "a"]), json!([["a", "b"]]), false),
            (json!(["b", "a", "b"]), json!([["b", "b", "a"]]), true),
            (json!(["a"]), json!([["a", "b"], ["a"]]), true),
            (json!([]), json!([[]]), true),
            (json!([]), json!([]), false),
        ] {
            assert_eq!(
                permits(&json!({"observed": observed, "permitted": permitted})).unwrap(),
                expected
            );
        }
    }

    #[test]
    fn rejects_invalid_and_oversized_snapshot() {
        assert!(permits(&json!({"observed": ["a", 1], "permitted": [["a"]]})).is_err());
        assert!(execute(&["--json".to_owned()], &vec![b' '; MAX_INPUT_BYTES + 1][..]).is_err());
    }
}

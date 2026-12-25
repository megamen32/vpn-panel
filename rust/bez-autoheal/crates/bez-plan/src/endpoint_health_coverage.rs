use serde_json::Value;
use std::io::{self, Read};

const MAX_ROWS: usize = 1024;
const MAX_INPUT_BYTES: u64 = 8 * 1024;

fn classify(available: bool) -> &'static str {
    if available {
        "not-selected-for-this-run"
    } else {
        "absent-from-probe-subscription"
    }
}

fn coverage(input: &Value) -> Result<Vec<&'static str>, &'static str> {
    let rows = input
        .as_array()
        .ok_or("expected an array of presence facts")?;
    if rows.len() > MAX_ROWS {
        return Err("endpoint coverage exceeds 1024 rows");
    }
    rows.iter()
        .map(|row| {
            row.as_bool()
                .map(classify)
                .ok_or("expected boolean availability")
        })
        .collect()
}

pub fn execute(args: &[String], input: impl Read) -> Result<String, Box<dyn std::error::Error>> {
    if args != ["--json"] {
        return Err("expected endpoint-health-coverage --json".into());
    }
    let mut bytes = Vec::new();
    input.take(MAX_INPUT_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_INPUT_BYTES {
        return Err(io::Error::other("endpoint coverage exceeds 8 KiB").into());
    }
    Ok(serde_json::to_string(&coverage(&serde_json::from_slice(
        &bytes,
    )?)?)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn reasons_preserve_position_and_duplicates() {
        assert_eq!(
            coverage(&json!([false, true, false])).unwrap(),
            [
                "absent-from-probe-subscription",
                "not-selected-for-this-run",
                "absent-from-probe-subscription"
            ]
        );
        assert!(coverage(&json!([])).unwrap().is_empty());
    }

    #[test]
    fn rejects_non_boolean_and_out_of_budget_input() {
        assert!(coverage(&json!([true, null])).is_err());
        assert!(coverage(&json!(vec![true; MAX_ROWS + 1])).is_err());
        assert!(execute(
            &["--json".into()],
            &[b' '; (MAX_INPUT_BYTES + 1) as usize][..]
        )
        .is_err());
    }
}

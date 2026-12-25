use serde_json::{json, Value};

const INVALID: &str = "expected groups of restricted probe observations";
const NO_LATENCY: f64 = 9_007_199_254_740_991.0;

fn decide(group: &Value) -> Result<Value, &'static str> {
    let attempts = group.as_array().ok_or(INVALID)?;
    let (successes, best, last_failure) = attempts.iter().enumerate().try_fold(
        (0_usize, None::<(usize, f64)>, None),
        |(successes, best, last_failure), (index, observation)| {
            let reachable = observation["reachable"].as_bool().ok_or(INVALID)?;
            let latency = match &observation["latencyMs"] {
                Value::Number(number) => number.as_f64().ok_or(INVALID)?,
                Value::Null => NO_LATENCY,
                _ => return Err(INVALID),
            };
            if reachable {
                let fastest = match best {
                    Some((_, current)) if current <= latency => best,
                    _ => Some((index, latency)),
                };
                Ok((successes + 1, fastest, last_failure))
            } else {
                Ok((successes, best, Some(index)))
            }
        },
    )?;
    let representative = best.map(|(index, _)| index).or(last_failure);
    let stability = match (attempts.len(), successes) {
        (0, _) => "skipped",
        (total, passed) if total == passed => "stable",
        (1, _) | (_, 1..) => "flaky",
        _ => "down",
    };
    Ok(
        json!({ "successes": successes, "representative": representative,
        "lastFailure": last_failure, "stability": stability }),
    )
}

pub fn adjudicate(input: &Value) -> Result<Vec<Value>, &'static str> {
    input
        .as_array()
        .ok_or(INVALID)?
        .iter()
        .map(decide)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stable_ties_use_first_and_failures_use_last() {
        let groups = json!([[
            {"reachable":true,"latencyMs":null},{"reachable":true,"latencyMs":3},
            {"reachable":true,"latencyMs":3}
        ], [
            {"reachable":false,"latencyMs":3},{"reachable":false,"latencyMs":null}
        ], [{"reachable":false,"latencyMs":2}], []]);
        assert_eq!(
            json!(adjudicate(&groups).unwrap()),
            json!([
                {"successes":3,"representative":1,"lastFailure":null,"stability":"stable"},
                {"successes":0,"representative":1,"lastFailure":1,"stability":"down"},
                {"successes":0,"representative":0,"lastFailure":0,"stability":"flaky"},
                {"successes":0,"representative":null,"lastFailure":null,"stability":"skipped"}
            ])
        );
        assert!(adjudicate(&json!([[{"reachable":null,"latencyMs":0}]])).is_err());
    }
}

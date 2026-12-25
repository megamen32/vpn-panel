use serde_json::{json, Value};

const INVALID: &str =
    "expected lane arrays with boolean reachable, named stability and unsigned counts";

fn summary(lane: &Value) -> Result<Value, &'static str> {
    let rows = lane.as_array().ok_or(INVALID)?;
    let counts = rows.iter().try_fold([0_u64; 7], |mut counts, row| {
        let reachable = row["reachable"].as_bool().ok_or(INVALID)?;
        let stability = match row["stability"].as_str() {
            Some("stable") => 1,
            Some("flaky") => 2,
            Some("down") => 3,
            Some("skipped") => 4,
            _ => return Err(INVALID),
        };
        counts[0] += u64::from(reachable);
        counts[stability] += 1;
        counts[5] = counts[5]
            .checked_add(row["attempts"].as_u64().ok_or(INVALID)?)
            .ok_or(INVALID)?;
        counts[6] = counts[6]
            .checked_add(row["successes"].as_u64().ok_or(INVALID)?)
            .ok_or(INVALID)?;
        Ok(counts)
    })?;
    Ok(json!({
        "reachable": counts[0], "stable": counts[1], "flaky": counts[2], "down": counts[3],
        "skipped": counts[4], "total": rows.len(), "attempts": counts[5], "successes": counts[6]
    }))
}

pub fn summarize(input: &Value) -> Result<Vec<Value>, &'static str> {
    input
        .as_array()
        .ok_or(INVALID)?
        .iter()
        .map(summary)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_true_false_flaky_down_and_skipped_separate() {
        let observed = json!([[
            {"reachable":true,"stability":"stable","attempts":3,"successes":3},
            {"reachable":true,"stability":"flaky","attempts":3,"successes":1},
            {"reachable":false,"stability":"flaky","attempts":1,"successes":0},
            {"reachable":false,"stability":"down","attempts":3,"successes":0},
            {"reachable":false,"stability":"skipped","attempts":0,"successes":0}
        ], []]);
        assert_eq!(
            json!(summarize(&observed).unwrap()),
            json!([
                {"reachable":2,"stable":1,"flaky":2,"down":1,"skipped":1,"total":5,"attempts":10,"successes":4},
                {"reachable":0,"stable":0,"flaky":0,"down":0,"skipped":0,"total":0,"attempts":0,"successes":0}
            ])
        );
    }

    #[test]
    fn absent_or_unknown_evidence_is_not_negative_evidence() {
        for input in [
            json!([[{"stability":"down","attempts":1,"successes":0}]]),
            json!([[{"reachable":false,"stability":"unknown","attempts":1,"successes":0}]]),
        ] {
            assert!(summarize(&input).is_err());
        }
    }
}

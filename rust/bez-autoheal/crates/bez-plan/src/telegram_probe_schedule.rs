//! Pure selection of a bounded set of attempts; no probe or route effects.
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read};

const MAX_INPUT_BYTES: usize = 256 * 1024;
const MAX_INPUT_CANDIDATES: usize = 1024;
const MAX_RECENT_ACTIVE: usize = 3;
const MAX_PROBES_PER_ROUND: usize = 8;

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

struct Observation {
    ok: bool,
    at: f64,
    streak: u8,
}

struct ScheduleInput<'a> {
    available: Vec<&'a str>,
    priority: Vec<&'a str>,
    observations: BTreeMap<&'a str, Observation>,
    cursor: u64,
}

fn id_list(value: &Value) -> io::Result<Vec<&str>> {
    value
        .as_array()
        .filter(|ids| ids.len() <= MAX_INPUT_CANDIDATES)
        .ok_or_else(|| invalid("invalid Telegram scheduler id list"))?
        .iter()
        .map(|value| {
            value
                .as_str()
                .filter(|id| !id.is_empty())
                .ok_or_else(|| invalid("invalid Telegram scheduler id"))
        })
        .collect()
}

fn typed_request(value: &Value) -> io::Result<ScheduleInput<'_>> {
    if value["schema_version"].as_u64() != Some(1) {
        return Err(invalid("invalid Telegram scheduler schema"));
    }
    let available = id_list(&value["available"])?;
    if available.iter().copied().collect::<BTreeSet<_>>().len() != available.len() {
        return Err(invalid("duplicate Telegram scheduler candidate"));
    }
    let priority = id_list(&value["priority"])?;
    let observations = value["observations"]
        .as_object()
        .filter(|entries| entries.len() <= MAX_INPUT_CANDIDATES)
        .ok_or_else(|| invalid("invalid Telegram scheduler observations"))?
        .iter()
        .map(|(id, data)| {
            let at = data["at"]
                .as_f64()
                .filter(|t| t.is_finite() && *t >= 0.0)
                .ok_or_else(|| invalid("invalid Telegram scheduler observation time"))?;
            let streak = data["streak"]
                .as_u64()
                .and_then(|n| u8::try_from(n).ok())
                .ok_or_else(|| invalid("invalid Telegram scheduler observation streak"))?;
            let ok = data["ok"]
                .as_bool()
                .ok_or_else(|| invalid("invalid Telegram scheduler observation result"))?;
            Ok::<_, io::Error>((id.as_str(), Observation { ok, at, streak }))
        })
        .collect::<Result<_, _>>()?;
    let cursor = value["cursor"]
        .as_u64()
        .ok_or_else(|| invalid("invalid Telegram scheduler cursor"))?;
    Ok(ScheduleInput {
        available,
        priority,
        observations,
        cursor,
    })
}

fn schedule<'a>(input: &ScheduleInput<'a>) -> io::Result<(Vec<&'a str>, u64)> {
    let available = input.available.iter().copied().collect::<BTreeSet<_>>();
    let mut seen = BTreeSet::new();
    let priority = input
        .priority
        .iter()
        .copied()
        .filter(|id| available.contains(id) && seen.insert(*id))
        .take(MAX_RECENT_ACTIVE)
        .collect::<Vec<_>>();
    let mut confirming = input
        .available
        .iter()
        .copied()
        .filter(|id| !priority.contains(id))
        .filter_map(|id| {
            input
                .observations
                .get(id)
                .filter(|item| item.ok && item.streak < 2)
                .map(|item| (id, item.at))
        })
        .collect::<Vec<_>>();
    // Stable ordering on equal timestamps preserves the caller's ranked order.
    confirming.sort_by(|a, b| a.1.partial_cmp(&b.1).expect("time is finite"));

    let maintenance_budget =
        MAX_PROBES_PER_ROUND - usize::from(input.available.len() > priority.len());
    let mut sample = priority
        .into_iter()
        .chain(confirming.into_iter().map(|(id, _)| id))
        .take(maintenance_budget)
        .collect::<Vec<_>>();
    let mut discovery = input
        .available
        .iter()
        .copied()
        .filter(|id| !sample.contains(id))
        .collect::<Vec<_>>();
    if !discovery.is_empty() {
        let start = (input.cursor % discovery.len() as u64) as usize;
        discovery.rotate_left(start);
    }
    let count = discovery.len().min(MAX_PROBES_PER_ROUND - sample.len());
    sample.extend(discovery.into_iter().take(count));
    let cursor = input
        .cursor
        .checked_add(count as u64)
        .ok_or_else(|| invalid("Telegram scheduler cursor overflow"))?;
    Ok((sample, cursor))
}

pub fn execute(args: &[String], reader: impl Read) -> Result<String, Box<dyn std::error::Error>> {
    if args != ["--json"] {
        return Err(invalid("expected telegram-probe-schedule --json").into());
    }
    let mut input = Vec::new();
    reader
        .take((MAX_INPUT_BYTES + 1) as u64)
        .read_to_end(&mut input)?;
    if input.len() > MAX_INPUT_BYTES {
        return Err(invalid("Telegram scheduler input exceeds byte limit").into());
    }
    let value = serde_json::from_slice(&input)?;
    let (sample, cursor) = schedule(&typed_request(&value)?)?;
    Ok(format!(
        "{}\n",
        json!({"schema_version": 1, "sample": sample, "cursor": cursor})
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stable_confirmation_fraction_and_discovery_budget() {
        let available = ["a", "b", "c", "d", "e", "f", "g", "h", "i", "j"];
        let observations = available
            .iter()
            .map(|id| {
                (
                    *id,
                    Observation {
                        ok: true,
                        at: 2.0,
                        streak: 1,
                    },
                )
            })
            .collect();
        let data = ScheduleInput {
            available: available.to_vec(),
            priority: vec!["x", "c", "a", "c", "e", "f"],
            observations,
            cursor: 1,
        };
        assert_eq!(
            schedule(&data).unwrap(),
            (vec!["c", "a", "e", "b", "d", "f", "g", "i"], 2),
        );
    }

    #[test]
    fn refuses_oversized_or_duplicate_input() {
        let args = ["--json".to_owned()];
        let body = json!({
            "schema_version": 1, "available": ["a", "a"], "priority": [], "observations": {}, "cursor": 0
        });
        assert!(execute(&args, body.to_string().as_bytes()).is_err());
        assert!(execute(&args, &vec![b' '; MAX_INPUT_BYTES + 1][..]).is_err());
    }
}

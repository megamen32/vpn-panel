//! Functional projection of legacy Geo cache health for already admitted peers.
use serde_json::{json, Map, Value};
use std::collections::BTreeSet;
use std::io::{self, Read};

const MAX_INPUT_BYTES: usize = 4 * 1024 * 1024;
const MAX_CANDIDATES: usize = 1024;
const GROUPS: [&str; 4] = ["US", "DE", "FI", "WORLD"];

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn nonnegative(value: &Value) -> Option<f64> {
    value.as_f64().filter(|x| x.is_finite() && *x >= 0.0)
}

fn score(value: &Value, now: f64, countries: &BTreeSet<&str>) -> Option<Value> {
    let history = value["history"].as_array()?;
    if !history
        .iter()
        .all(|item| matches!(item.as_u64(), Some(0 | 1)))
    {
        return None;
    }
    let ok = value["ok"].as_bool()?;
    let last_success = nonnegative(&value["last_success"])?;
    let checked = value
        .get("last_checked")
        .cloned()
        .unwrap_or_else(|| json!(0));
    let last_checked = nonnegative(&checked)?;
    let latency = &value["latency_ms"];
    let country = &value["country"];
    if last_success > last_checked
        || last_checked > now
        || (!latency.is_null() && !nonnegative(latency).is_some_and(|x| x < 60_000.0))
        || (!country.is_null()
            && !country
                .as_str()
                .is_some_and(|name| countries.contains(name)))
        || (ok
            && (last_success == 0.0
                || latency.is_null()
                || country.is_null()
                || country == "RU"
                || history.last().and_then(Value::as_u64) != Some(1)))
    {
        return None;
    }
    Some(json!({
        "history": &history[history.len().saturating_sub(20)..],
        "last_success": value["last_success"], "last_checked": checked,
        "latency_ms": latency, "country": country, "ok": ok
    }))
}

fn ids(value: &Value, limit: usize) -> io::Result<Vec<&str>> {
    value
        .as_array()
        .filter(|items| items.len() <= limit)
        .ok_or_else(|| invalid("invalid Proxy5 cache list"))?
        .iter()
        .map(|item| {
            item.as_str()
                .filter(|id| !id.is_empty())
                .ok_or_else(|| invalid("invalid Proxy5 cache id"))
        })
        .collect()
}

fn restore(input: &Value) -> io::Result<Value> {
    let now = nonnegative(&input["now"]).ok_or_else(|| invalid("invalid Proxy5 cache time"))?;
    let countries = ids(&input["countries"], 256)?
        .into_iter()
        .collect::<BTreeSet<_>>();
    let candidates = ids(&input["ids"], MAX_CANDIDATES)?;
    let raw_scores = input["scores"]
        .as_object()
        .filter(|entries| entries.len() <= MAX_CANDIDATES)
        .ok_or_else(|| invalid("invalid Proxy5 cache scores"))?;
    let scores = candidates
        .into_iter()
        .filter_map(|id| {
            score(raw_scores.get(id)?, now, &countries).map(|view| (id.to_owned(), view))
        })
        .collect::<Map<_, _>>();
    let selected = GROUPS
        .into_iter()
        .filter_map(|group| {
            let id = input["selected"][group].as_str()?;
            scores
                .contains_key(id)
                .then(|| (group.to_owned(), json!(id)))
        })
        .collect::<Map<_, _>>();
    Ok(json!({"scores": scores, "selected": selected}))
}

pub fn execute(flags: &[String], reader: impl Read) -> Result<String, Box<dyn std::error::Error>> {
    if flags != ["--json"] {
        return Err(invalid("expected proxy5-cache-health --json").into());
    }
    let mut buffer = Vec::new();
    reader
        .take((MAX_INPUT_BYTES + 1) as u64)
        .read_to_end(&mut buffer)?;
    if buffer.len() > MAX_INPUT_BYTES {
        return Err(invalid("Proxy5 health cache exceeds byte limit").into());
    }
    Ok(format!("{}\n", restore(&serde_json::from_slice(&buffer)?)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_valid_admitted_scores_and_selections_remain() {
        let mut history = vec![0; 21];
        history.push(1);
        let valid = json!({"history":history,"last_success":95,"last_checked":97,
            "latency_ms":20.5,"country":"US","ok":true});
        let mut bad = valid.clone();
        bad["history"][0] = json!(true); // Must validate even before the retained window.
        let mut future = valid.clone();
        future["last_checked"] = json!(101);
        let input = json!({
            "now":100, "ids":["good","bad","future"],"countries":["US"],
            "scores":{"good":valid,"bad":bad,"future":future,"outside":valid},
            "selected":{"US":"good","DE":"bad","WORLD":"outside","other":"good"}
        });
        let result = restore(&input).unwrap();
        assert_eq!(result["selected"], json!({"US":"good"}));
        assert_eq!(result["scores"].as_object().unwrap().len(), 1);
        assert_eq!(
            result["scores"]["good"]["history"]
                .as_array()
                .unwrap()
                .len(),
            20
        );
    }

    #[test]
    fn bounds_the_request() {
        assert!(execute(&["--json".to_owned()], &vec![b' '; MAX_INPUT_BYTES + 1][..]).is_err());
    }
}

//! Pure classification of allowlisted OCX transport facts, with bounded JSON I/O.
use serde_json::Value;
use std::io::{self, Read};

const MAX_BYTES: usize = 256 * 1024;
const MAX_BATCH: usize = 128;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Event {
    Stall,
    Success,
}

impl Event {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Stall => "stall",
            Self::Success => "success",
        }
    }
}

fn number(value: &Value) -> Option<f64> {
    // Preserve Python's numeric comparison for Bool and Int in the old wire.
    value
        .as_f64()
        .or_else(|| value.as_bool().map(|value| if value { 1.0 } else { 0.0 }))
}

fn positive_integer(value: &Value) -> bool {
    value.as_u64().is_some_and(|count| count > 0) || value.as_bool() == Some(true)
}

fn classify(facts: &Value) -> Option<Event> {
    if facts["protocol"] != "responses"
        || facts["provider"] != "openai"
        || facts["adapter"] != "openai-responses"
        || facts["sent"].as_bool() != Some(true)
    {
        return None;
    }
    let status = number(&facts["status"])?;
    if number(&facts["attemptStatus"])? != status {
        return None;
    }
    let silent_close = status == 502.0
        && facts["errorCode"] == "upstream_server_error"
        && facts["closeCode"].is_null()
        && facts["terminalErrorStatus"].is_null();
    if (status == 504.0 || silent_close)
        && ["upstreamFrames", "relayedEvents", "pongs"]
            .iter()
            .all(|key| number(&facts[*key]) == Some(0.0))
        && positive_integer(&facts["pings"])
        && facts["firstFrameMs"].is_null()
        && facts["terminalEvent"].is_null()
    {
        return Some(Event::Stall);
    }
    if status == 200.0
        && facts["reused"].as_bool() == Some(false)
        && facts["terminalEvent"] == "response.completed"
        && positive_integer(&facts["relayedEvents"])
    {
        return Some(Event::Success);
    }
    None
}

pub fn execute(args: &[String], reader: impl Read) -> Result<String, Box<dyn std::error::Error>> {
    if args != ["--json"] {
        return Err(io::Error::other("expected ocx-event-classify --json").into());
    }
    let mut buffer = Vec::new();
    reader
        .take((MAX_BYTES + 1) as u64)
        .read_to_end(&mut buffer)?;
    if buffer.len() > MAX_BYTES {
        return Err(io::Error::other("OCX event input exceeds byte limit").into());
    }
    let facts: Vec<Value> = serde_json::from_slice(&buffer)?;
    if facts.len() > MAX_BATCH {
        return Err(io::Error::other("OCX event input exceeds batch limit").into());
    }
    let events = facts
        .iter()
        .map(|record| classify(record).map(Event::as_str))
        .collect::<Vec<_>>();
    Ok(format!("{}\n", serde_json::to_string(&events)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn functional_event_table() {
        let baseline = json!({
            "protocol":"responses", "provider":"openai", "adapter":"openai-responses",
            "status":504, "attemptStatus":504, "sent":true, "upstreamFrames":0,
            "relayedEvents":0, "pongs":0, "pings":6
        });
        assert_eq!(classify(&baseline), Some(Event::Stall));
        for (field, invalid) in [
            ("protocol", json!("chat")),
            ("provider", json!("other")),
            ("attemptStatus", json!(429)),
            ("sent", json!(1)),
            ("pings", json!(2.0)),
            ("terminalEvent", json!("unexpected")),
            ("pongs", json!(1)),
        ] {
            let mut facts = baseline.clone();
            facts[field] = invalid;
            assert_eq!(classify(&facts), None, "{field}");
        }
        let mut facts = baseline;
        facts["status"] = json!(200);
        facts["attemptStatus"] = json!(200);
        facts["reused"] = json!(false);
        facts["terminalEvent"] = json!("response.completed");
        facts["relayedEvents"] = json!(3);
        assert_eq!(classify(&facts), Some(Event::Success));
    }

    #[test]
    fn bounded_json_request() {
        let args = ["--json".to_owned()];
        assert!(execute(&args, &vec![b' '; MAX_BYTES + 1][..]).is_err());
        let oversized = serde_json::to_vec(&vec![Value::Null; MAX_BATCH + 1]).unwrap();
        assert!(execute(&args, &oversized[..]).is_err());
        assert_eq!(
            execute(&args, b"[null,{}]".as_slice()).unwrap(),
            "[null,null]\n"
        );
    }
}

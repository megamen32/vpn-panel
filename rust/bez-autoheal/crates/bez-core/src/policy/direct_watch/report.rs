//! The note that the administrator's part of the Smart mode leaves for the
//! program of the person: an ordinary account may not read the network card.
use super::stalls::Stalled;
use serde_json::{json, Value};

pub const FILE: &str = "direct-stalls.json";
const MAX_ROWS: usize = 32;

/// The rows with one more. `number` grows, so a reader knows what is new.
pub fn with(note: &Value, stalled: &Stalled) -> Value {
    let mut rows = note["stalls"].as_array().cloned().unwrap_or_default();
    let number = rows
        .last()
        .and_then(|row| row["number"].as_u64())
        .unwrap_or(0)
        + 1;
    rows.push(json!({"number":number,"host":stalled.host,"address":stalled.address}));
    let extra = rows.len().saturating_sub(MAX_ROWS);
    json!({"version":1,"run":note["run"],"stalls":rows.split_off(extra)})
}

/// An empty note of a new run; its numbers start again.
pub fn start(run: u64) -> Value {
    json!({"version":1,"run":run,"stalls":[]})
}

/// How far a note was read: its run and its last number.
pub type Place = (u64, u64);

/// The rows after `place`, and the place to go on from.
pub fn after(note: &Value, place: Option<Place>) -> (Option<Place>, Vec<Stalled>) {
    let (Some(run), true) = (note["run"].as_u64(), note["version"] == 1) else {
        return (place, Vec::new());
    };
    let read = place
        .filter(|(before, _)| *before == run)
        .map_or(0, |(_, number)| number);
    let rows = note["stalls"].as_array().map_or(&[][..], Vec::as_slice);
    let found = rows
        .iter()
        .filter_map(|row| {
            let stalled = Stalled {
                host: row["host"].as_str()?.into(),
                address: row["address"].as_str()?.parse().ok()?,
            };
            Some((row["number"].as_u64()?, stalled))
        })
        .filter(|(number, _)| *number > read)
        .collect::<Vec<_>>();
    let last = found.iter().map(|(number, _)| *number).fold(read, u64::max);
    // What stood there before the first look is about another time.
    let news = if place.is_some() { found } else { Vec::new() };
    (
        Some((run, last)),
        news.into_iter().map(|(_, stalled)| stalled).collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reader_gets_each_row_once_and_starts_again_with_a_new_run() {
        let site = |host: &str| Stalled {
            host: host.into(),
            address: [1, 1, 1, 1].into(),
        };
        let old = with(&start(1), &site("old.org"));
        let (place, news) = after(&old, None);
        assert!(news.is_empty());
        let note = with(&old, &site("new.org"));
        let (place, news) = after(&note, place);
        assert_eq!(news, [site("new.org")]);
        assert!(after(&note, place).1.is_empty());
        let again = with(&start(2), &site("next.org"));
        assert_eq!(after(&again, place).1, [site("next.org")]);
        assert_eq!(after(&json!({"stalls":"?"}), place), (place, Vec::new()));
        let full = (0..99).fold(start(1), |note, _| with(&note, &site("a.org")));
        assert_eq!(full["stalls"].as_array().unwrap().len(), MAX_ROWS);
        assert_eq!(full["stalls"][MAX_ROWS - 1]["number"], 99);
    }
}

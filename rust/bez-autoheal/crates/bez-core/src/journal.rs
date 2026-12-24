//! The decisions of one device, written so that another device can repeat them.
//!
//! A journal is a text of JSON lines. A `start` line carries the state from
//! which the following events begin; every event line carries the digest of the
//! step that it produced. Replaying the events must give the same digests on
//! every system; the first line that does not is a bug in the core or a sign
//! that the versions differ.

use crate::control::{advance, Event, State, Step};
use crate::digest::sha256;
use serde::{Deserialize, Serialize};
use std::fmt;

const SCHEMA: &str = "bez.decisions.v1";
/// About a day of rounds. Then a new journal begins.
pub const MAX_BYTES: usize = 512 * 1024;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Origin {
    pub version: String,
    pub platform: String,
}

#[derive(Serialize, Deserialize)]
#[serde(
    tag = "line",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
enum Line {
    Start {
        schema: String,
        origin: Origin,
        state: State,
    },
    Event {
        event: Event,
        step: String,
    },
}

fn text(line: &Line) -> Result<String, serde_json::Error> {
    serde_json::to_string(line).map(|text| text + "\n")
}

pub fn start(origin: &Origin, state: &State) -> Result<String, serde_json::Error> {
    text(&Line::Start {
        schema: SCHEMA.into(),
        origin: origin.clone(),
        state: state.clone(),
    })
}

pub fn entry(event: &Event, step: &Step) -> Result<String, serde_json::Error> {
    text(&Line::Event {
        event: event.clone(),
        step: digest(step)?,
    })
}

fn digest(step: &Step) -> Result<String, serde_json::Error> {
    serde_json::to_vec(step).map(|bytes| sha256(&bytes))
}

#[derive(Clone, Debug, PartialEq)]
pub struct Replay {
    pub origins: Vec<Origin>,
    pub events: usize,
    pub state: State,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Broken {
    pub line: usize,
    pub reason: String,
}

impl fmt::Display for Broken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "journal line {}: {}", self.line, self.reason)
    }
}

impl std::error::Error for Broken {}

pub fn replay(journal: &str) -> Result<Replay, Broken> {
    journal
        .lines()
        .enumerate()
        .try_fold(None, |replay: Option<Replay>, (index, line)| {
            follow(replay, line).map(Some).map_err(|reason| Broken {
                line: index + 1,
                reason,
            })
        })?
        .ok_or(Broken {
            line: 1,
            reason: "the journal is empty".into(),
        })
}

fn follow(replay: Option<Replay>, line: &str) -> Result<Replay, String> {
    match serde_json::from_str(line).map_err(|error| error.to_string())? {
        Line::Start { schema, .. } if schema != SCHEMA => Err("unknown journal schema".into()),
        Line::Start { origin, state, .. } => {
            let (origins, events) =
                replay.map_or_else(Default::default, |replay| (replay.origins, replay.events));
            Ok(Replay {
                origins: origins.into_iter().chain([origin]).collect(),
                events,
                state,
            })
        }
        Line::Event { event, step } => {
            let replay = replay.ok_or("the journal has no starting state")?;
            let next = advance(&replay.state, &event).map_err(|error| error.to_string())?;
            if digest(&next).map_err(|error| error.to_string())? != step {
                return Err("the same event led to another decision".into());
            }
            Ok(Replay {
                events: replay.events + 1,
                state: next.state,
                ..replay
            })
        }
    }
}

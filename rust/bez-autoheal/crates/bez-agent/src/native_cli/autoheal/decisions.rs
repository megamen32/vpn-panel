//! Keeps the state of the automatic choice between rounds and writes every
//! event into a journal that another device can replay.

use super::*;
use bez_core::control::{State, Step};
use bez_core::journal;

const JOURNAL: &str = "native-decisions.jsonl";
const PREVIOUS: &str = "native-decisions-previous.jsonl";

pub(super) struct Decisions {
    pub(super) state: State,
    started: bool,
}

impl Decisions {
    pub(super) fn new() -> Self {
        Self {
            state: control::initial(),
            started: false,
        }
    }

    /// The journal explains decisions and must never prevent one, so a full or
    /// read-only disk costs only the record.
    pub(super) fn advance(&mut self, root: &Path, event: &Event) -> Result<Step> {
        let step = control::advance(&self.state, event)?;
        self.started = record(root, &self.state, event, &step, !self.started).is_ok();
        self.state = step.state.clone();
        Ok(step)
    }
}

fn origin() -> journal::Origin {
    journal::Origin {
        version: env!("CARGO_PKG_VERSION").into(),
        platform: format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH),
    }
}

fn record(root: &Path, before: &State, event: &Event, step: &Step, starts: bool) -> Result<()> {
    let path = root.join(JOURNAL);
    let stored = match path.symlink_metadata() {
        Ok(_) => String::from_utf8(read_file(&path, 2 * journal::MAX_BYTES as u64, true)?)?,
        Err(_) => String::new(),
    };
    let full = stored.len() > journal::MAX_BYTES;
    if full {
        atomic_write(&root.join(PREVIOUS), stored.as_bytes())?;
    }
    let kept = if full { "" } else { stored.as_str() };
    let start = if starts || kept.is_empty() {
        journal::start(&origin(), before)?
    } else {
        String::new()
    };
    let entry = journal::entry(event, step)?;
    atomic_write(&path, [kept, &start, &entry].concat().as_bytes())
}

/// Repeats the decisions of a journal from this or another device.
pub(super) fn check(root: &Path, file: Option<&Path>) -> Result<Value> {
    let own = root.join(JOURNAL);
    let text = String::from_utf8(read_file(
        file.unwrap_or(&own),
        2 * journal::MAX_BYTES as u64,
        false,
    )?)?;
    let replay = journal::replay(&text)?;
    Ok(
        json!({"status":"same","events":replay.events,"origins":replay.origins,
        "replayedOn":origin()}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn folder() -> PathBuf {
        let path = std::env::temp_dir().join(format!("bez-decisions-{}", secure_token().unwrap()));
        fs::create_dir(&path).unwrap();
        path
    }
    fn change() -> Event {
        Event::ContextChanged {
            cooldown_ms: 60_000,
            vote_ttl_ms: 600_000,
        }
    }

    /// Protects support: what the program did must be repeatable from the file
    /// alone, also after a restart and after the file was full.
    #[test]
    fn the_file_repeats_every_decision_across_restarts_and_a_full_journal() {
        let root = folder();
        for _ in 0..2 {
            let mut decisions = Decisions::new();
            decisions.advance(&root, &change()).unwrap();
            decisions
                .advance(&root, &Event::Restored { failed: true })
                .unwrap();
        }
        let report = check(&root, None).unwrap();
        assert_eq!(report["events"], 4);
        assert_eq!(report["origins"].as_array().unwrap().len(), 2);

        let path = root.join(JOURNAL);
        let text = fs::read_to_string(&path).unwrap();
        let many = text.repeat(journal::MAX_BYTES / text.len() + 1);
        atomic_write(&path, many.as_bytes()).unwrap();
        let mut decisions = Decisions::new();
        decisions.advance(&root, &change()).unwrap();
        assert_eq!(check(&root, None).unwrap()["events"], 1);
        assert!(check(&root, Some(&root.join(PREVIOUS))).is_ok());
        fs::remove_dir_all(root).unwrap();
    }

    /// A disk without space must not stop the repair of the connection.
    #[test]
    fn a_journal_that_cannot_be_written_does_not_stop_a_decision() {
        let root = folder();
        fs::create_dir(root.join(JOURNAL)).unwrap();
        let mut decisions = Decisions::new();
        decisions.advance(&root, &change()).unwrap();
        assert_eq!(decisions.state.generation.0, 1);
        fs::remove_dir_all(root).unwrap();
    }
}

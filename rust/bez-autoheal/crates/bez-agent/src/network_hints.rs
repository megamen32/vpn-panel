//! What other devices met in networks of each kind, as the panel sums it up.
//!
//! Once a day the device asks for it and, if the person agreed to send
//! statistics, adds its own numbers from `bez_core::network_memory::summary`.
use bez_core::network_memory::{summary, Waits};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::Read;
use std::path::Path;
use std::sync::Mutex;

const FILE: &str = "network-hints.json";
const LIMIT: u64 = 256 * 1024;
const DAY_MS: u64 = 86_400_000;
const RETRY_MS: u64 = 3_600_000;

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub(crate) struct Hints {
    tried_at_ms: u64,
    received_at_ms: u64,
    /// Networks seen before this moment were already told.
    sent_at_ms: u64,
    pub(crate) kinds: Waits,
}

pub(crate) fn read(root: &Path) -> Hints {
    let mut bytes = Vec::new();
    std::fs::File::open(root.join(FILE))
        .and_then(|file| file.take(LIMIT).read_to_end(&mut bytes))
        .ok()
        .and_then(|_| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

/// Whether to ask now. A clock set back must not silence the device.
fn due(hints: &Hints, now: u64) -> bool {
    let passed = |at: u64, wait: u64| at > now || now - at >= wait;
    passed(hints.received_at_ms, DAY_MS) && passed(hints.tried_at_ms, RETRY_MS)
}

pub(crate) fn exchange(
    root: &Path,
    now: u64,
    consent: impl FnOnce() -> bool,
    post: impl FnOnce(&Value) -> Result<Value, String>,
    write: impl Fn(&Path, &Value) -> Result<(), String>,
) {
    static ONE: Mutex<()> = Mutex::new(());
    let Ok(_guard) = ONE.try_lock() else {
        return;
    };
    let before = read(root);
    if !due(&before, now) {
        return;
    }
    let save = |hints: &Hints| write(&root.join(FILE), &json!(hints));
    let tried = Hints {
        tried_at_ms: now,
        ..before
    };
    // Unable to remember the attempt, it would ask again after every check.
    if save(&tried).is_err() {
        return;
    }
    let networks = if consent() {
        // An older visit than a day is no news even after a long silence.
        let since = tried.sent_at_ms.min(now).max(now.saturating_sub(DAY_MS));
        summary(&crate::network_memory::read(root), since, |id| {
            id != bez_core::policy::system_route::TAG && !bez_import::is_imported(id)
        })
    } else {
        Vec::new()
    };
    let networks = networks
        .into_iter()
        .take(8)
        .map(|(kind, waits)| json!({"kind":kind,"waits":waits}))
        .collect::<Vec<_>>();
    let sent = !networks.is_empty();
    let answer = post(&json!({ "networks": networks }))
        .ok()
        .and_then(|answer| serde_json::from_value::<Waits>(answer["kinds"].clone()).ok());
    if let Some(kinds) = answer {
        let _ = save(&Hints {
            received_at_ms: now,
            sent_at_ms: if sent { now } else { tried.sent_at_ms },
            kinds,
            ..tried
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    fn write(path: &Path, value: &Value) -> Result<(), String> {
        std::fs::write(path, value.to_string()).map_err(|error| error.to_string())
    }
    fn folder(name: &str) -> std::path::PathBuf {
        let root = std::env::temp_dir().join(format!("bez-hints-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        root
    }

    #[test]
    fn it_tells_once_a_day_only_with_consent_and_never_foreign_servers() {
        let root = folder("consent");
        let now = 40 * DAY_MS;
        let row =
            |id: &str| json!({"endpoint":id,"reachable":true,"latencyMs":50,"speedMbps":90.0});
        let run = json!({"network":{"key":"secret","kind":"wifi"},"finishedAtUnixMs":now - 5,
            "results":[row("de-tcp"),row("import-1"),row("bez-system")]});
        crate::network_memory::learn(&root, &run, write).unwrap();
        let sent = RefCell::new(Vec::new());
        let ask = |at, consent: bool, answer: Result<Value, String>| {
            exchange(
                &root,
                at,
                || consent,
                |body| {
                    sent.borrow_mut().push(body.clone());
                    answer
                },
                write,
            )
        };
        let answer = || Ok(json!({"ok":true,"kinds":{"cellular":{"fi-tcp":900}}}));
        ask(now, false, answer());
        assert_eq!(sent.borrow()[0], json!({"networks":[]}));
        assert_eq!(read(&root).kinds["cellular"]["fi-tcp"], 900);
        ask(now + DAY_MS - 1, true, answer());
        assert_eq!(sent.borrow().len(), 1);
        std::fs::remove_file(root.join(FILE)).unwrap();
        ask(now, true, Err("offline".into()));
        assert_eq!(
            sent.borrow()[1],
            json!({"networks":[{"kind":"wifi","waits":{"de-tcp":210}}]})
        );
        ask(now + 1000, true, answer());
        assert_eq!(sent.borrow().len(), 2);
        ask(now + RETRY_MS, true, answer());
        assert_eq!(sent.borrow()[2], sent.borrow()[1]);
        ask(now + RETRY_MS + DAY_MS, true, answer());
        assert_eq!(sent.borrow()[3], json!({"networks":[]}));
        std::fs::remove_dir_all(root).unwrap();
    }
}

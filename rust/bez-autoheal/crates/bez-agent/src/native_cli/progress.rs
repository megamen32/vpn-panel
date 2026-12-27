//! Persists the stage of a running connection change so the web UI and the
//! tray can show it while OS readback is still settling. The stage logic is
//! pure and lives in `bez_platform::ui::transition`; this module only reads
//! and writes the journal file.
use super::*;
use bez_platform::ui::transition::{self, Stage, Transition};

const FILE: &str = "transition-state.json";

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(u128::from(u64::MAX)) as u64
}
fn read(root: &Path) -> Option<Transition> {
    read_file(&root.join(FILE), 65_536, false)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
}
fn write(root: &Path, value: &Transition) {
    // Progress is advisory; a failed write never fails the change itself.
    if let Ok(bytes) = serde_json::to_vec(value) {
        let _ = atomic_write(&root.join(FILE), &bytes);
    }
}
fn own(root: &Path) -> Option<Transition> {
    read(root).filter(|value| value.owner == std::process::id() && !value.stage.terminal())
}
/// Reports that the running change of this process reached `stage`.
pub(super) fn step(root: &Path, stage: Stage) {
    if let Some(current) = own(root) {
        write(root, &transition::advance(current, stage, now_ms()));
    }
}
/// Runs `run` and journals its stages when the command changes the connection.
pub(super) fn tracked(
    root: &Path,
    parts: &[&str],
    run: impl FnOnce() -> Result<String>,
) -> Result<String> {
    let Some((action, target)) = transition::classify(parts) else {
        return run();
    };
    save_journal(root);
    write(
        root,
        &transition::begin(action, &target, std::process::id(), now_ms()),
    );
    let result = run();
    step(root, Stage::Verifying);
    let outcome = result
        .as_ref()
        .map(|_| ())
        .map_err(|error| error.to_string());
    if let Some(current) = own(root) {
        write(root, &transition::finish(current, outcome, now_ms()));
    }
    result
}
/// The change to show right now, if any.
pub fn view(root: &Path) -> Option<Value> {
    let now = now_ms();
    read(root)
        .filter(|value| transition::visible(value, now))
        .map(|value| transition::view(&value, now))
}

#[test]
fn warm_journal_keeps_the_cause_without_the_command_output() {
    let failed=transition::finish(transition::begin("endpoint","auto",1,100),
        Err("secret SSL_connect: SSL_ERROR_SYSCALL in connection to t.me:443 ; previous state restored".into()),200);
    let row = journal_entry(&failed);
    assert!(row["message"].as_str().unwrap().contains("t.me"));
    assert!(row["message"].as_str().unwrap().contains("прежн"));
    assert!(!row.to_string().contains("secret"));
}

fn journal_entry(change: &Transition) -> Value {
    let action = match change.action.as_str() {
        "endpoint" if change.target == "auto" => "Автовыбор выхода",
        "endpoint" => "Выбор выхода",
        "connection" => "Режим подключения",
        "routing" => "Маршрутизация",
        _ => "Настройки подключения",
    };
    let message = match change.error.as_deref() {
        None => format!("{action} — готово"),
        Some(error) => {
            let reason = if error.contains("t.me:443") && error.contains("SSL") {
                "не удалось установить защищённое соединение с t.me"
            } else if error.contains("Telegram traffic check failed") {
                "t.me не прошёл проверку доступности"
            } else {
                "изменение не удалось"
            };
            let restored = if error.contains("previous state restored") {
                ". Возвращено прежнее подключение"
            } else {
                ""
            };
            format!("{action} — {reason}{restored}")
        }
    };
    json!({"at":change.updated_at_unix_ms,"message":message})
}

pub(super) fn journal(root: &Path) -> Value {
    let stored = optional_json(&root.join("connection-events.json"), json!([])).unwrap_or_default();
    let last = read(root)
        .filter(|c| c.stage.terminal())
        .map(|c| journal_entry(&c));
    json!(last
        .iter()
        .chain(
            stored
                .as_array()
                .into_iter()
                .flatten()
                .filter(|row| Some(*row) != last.as_ref())
        )
        .take(12)
        .collect::<Vec<_>>())
}

fn save_journal(root: &Path) {
    if let Ok(bytes) = serde_json::to_vec(&journal(root)) {
        let _ = atomic_write(&root.join("connection-events.json"), &bytes);
    }
}

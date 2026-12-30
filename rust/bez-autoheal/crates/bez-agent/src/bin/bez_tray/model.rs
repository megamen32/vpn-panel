//! What the tray knows and does, the same for every system. The renderer draws
//! `view` and carries out what a step returns; it decides nothing itself.
#![cfg_attr(not(any(target_os = "macos", windows)), allow(dead_code))]
use super::http::{confirmed_payload, poll_interval, ActionOutcome, Client};
use bez_platform::ui::tray::{
    tray_view, turn::Turn, DesktopTrayContext, DesktopTraySnapshot, TrayView,
};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::sync::Arc;

pub enum Work {
    Refresh,
    Action(Value),
    #[cfg_attr(not(windows), allow(dead_code))]
    Stop,
}

pub enum Event {
    Snapshot(Box<Result<DesktopTraySnapshot, String>>),
    Action(Result<ActionOutcome, String>),
    /// The person looked at a warning and decided against the change.
    Declined,
    Quit(Result<(), String>),
}

#[derive(Debug, PartialEq)]
pub enum Effect {
    Send(Value),
    /// The payload already carries the consent; it goes only after a yes.
    Ask {
        payload: Value,
        message: String,
    },
    Exit,
}

#[derive(Default)]
pub struct Model {
    pub snapshot: Option<DesktopTraySnapshot>,
    pub api_error: Option<String>,
    /// Stays until the next choice, so that the person can read it.
    pub failure: Option<String>,
    pub turn: Turn,
}

fn is_quit(choice: &Value) -> bool {
    choice["action"] == "quit"
}

impl Model {
    pub fn quit(self) -> (Self, Option<Effect>) {
        self.choose(&json!({"action":"quit"}))
    }

    pub fn choose(self, choice: &Value) -> (Self, Option<Effect>) {
        let accepted = self.turn.accepts(choice);
        let failure = self.failure.filter(|_| !accepted);
        let (turn, start) = self.turn.choose(choice);
        let next = Self {
            turn,
            failure,
            ..self
        };
        (next, start.map(Effect::Send))
    }

    fn changed(self, failure: Option<String>) -> (Self, Option<Effect>) {
        let (turn, start) = self.turn.changed();
        let next = Self {
            turn,
            failure: failure.or(self.failure),
            ..self
        };
        (next, start.map(Effect::Send))
    }

    pub fn step(self, event: Event) -> (Self, Option<Effect>) {
        match event {
            Event::Snapshot(seen) => {
                let (snapshot, api_error) = match *seen {
                    Ok(snapshot) => (Some(snapshot), None),
                    Err(error) => (self.snapshot, Some(error)),
                };
                let next = Self {
                    snapshot,
                    api_error,
                    ..self
                };
                (next, None)
            }
            Event::Action(Ok(ActionOutcome::Confirmation {
                payload,
                message,
                confirmation,
            })) if !self.turn.will_stop() => {
                let payload = confirmed_payload(payload, &confirmation);
                (self, Some(Effect::Ask { payload, message }))
            }
            // Nobody has to agree to a change that a stop follows.
            Event::Action(Ok(_)) | Event::Declined => self.changed(None),
            Event::Action(Err(error)) => {
                let failure = if error.contains("previous state restored") {
                    "Выбор не прошёл проверку. Возвращено прежнее подключение".into()
                } else {
                    error
                };
                self.changed(Some(failure))
            }
            Event::Quit(Ok(())) => (self, Some(Effect::Exit)),
            Event::Quit(Err(error)) => self.changed(Some(format!("Не удалось выйти: {error}"))),
        }
    }

    pub fn view(&self, now_unix_ms: u64) -> TrayView {
        tray_view(
            self.snapshot.as_ref(),
            DesktopTrayContext {
                turn: Some(&self.turn),
                api_error: self.api_error.as_deref(),
                failure: self.failure.as_deref(),
                now_unix_ms,
            },
        )
    }
}

/// Everything of BezVPN stops, this program with it as the last one.
fn quit_everything() -> Result<(), String> {
    let folder = std::env::current_exe().map_err(|error| error.to_string())?;
    let folder = folder.parent().ok_or("Не найдена программа BezVPN")?;
    let program = bez_platform::runtime_update::artifact_path(folder, "bez");
    let mut command = std::process::Command::new(program);
    command
        .args(["runtime", "quit"])
        .stdin(std::process::Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    let done = command.output().map_err(|error| error.to_string())?;
    if done.status.success() {
        return Ok(());
    }
    let said = String::from_utf8_lossy(&done.stderr);
    Err(said.trim().chars().take(400).collect())
}

/// Reads the state again and again, and runs each choice on a thread of its
/// own, so that the stages of the change show. Nothing changes at the start.
pub fn worker(
    client: Client,
    receiver: Receiver<Work>,
    emit: impl Fn(Event) -> bool + Clone + Send + 'static,
) {
    if !emit(Event::Snapshot(Box::new(client.snapshot()))) {
        return;
    }
    let running = Arc::new(AtomicUsize::new(0));
    loop {
        match receiver.recv_timeout(poll_interval(running.load(Ordering::Acquire) != 0)) {
            Ok(Work::Stop) | Err(RecvTimeoutError::Disconnected) => return,
            Ok(Work::Action(payload)) => {
                running.fetch_add(1, Ordering::Release);
                let (emit, running) = (emit.clone(), Arc::clone(&running));
                std::thread::spawn(move || {
                    let done = if is_quit(&payload) {
                        Event::Quit(quit_everything())
                    } else {
                        Event::Action(client.action(payload))
                    };
                    running.fetch_sub(1, Ordering::Release);
                    emit(done);
                    emit(Event::Snapshot(Box::new(client.snapshot())));
                });
            }
            Ok(Work::Refresh) | Err(RecvTimeoutError::Timeout) => {}
        }
        if !emit(Event::Snapshot(Box::new(client.snapshot()))) {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exit(group: &str) -> Value {
        json!({"action":"group-endpoint","group":group,"value":"fi"})
    }

    #[test]
    fn a_failure_stays_until_the_next_choice_and_frees_the_menu() {
        let (model, sent) = Model::default().choose(&exit("main"));
        assert_eq!(sent, Some(Effect::Send(exit("main"))));
        let (model, sent) = model.step(Event::Action(Err("Сервер не отвечает".into())));
        assert!(sent.is_none() && !model.turn.changing());
        let model = model
            .step(Event::Snapshot(Box::new(Err("нет связи".into()))))
            .0;
        assert_eq!(model.failure.as_deref(), Some("Сервер не отвечает"));
        assert!(model.choose(&exit("ai")).0.failure.is_none());
    }

    #[test]
    fn a_warning_is_asked_about_and_a_refusal_lets_the_next_choice_run() {
        let ask = || {
            Event::Action(Ok(ActionOutcome::Confirmation {
                payload: exit("main"),
                message: "Точно?".into(),
                confirmation: "yes".into(),
            }))
        };
        let model = Model::default().choose(&exit("main")).0;
        let (model, asked) = model.step(ask());
        let Some(Effect::Ask { payload, .. }) = asked else {
            panic!("no question");
        };
        assert_eq!(payload["confirmation"], "yes");
        let model = model.choose(&exit("ai")).0;
        let (model, sent) = model.step(Event::Declined);
        assert_eq!(sent, Some(Effect::Send(exit("ai"))));
        // Leaving needs no answer to the warning of a change before it.
        let (model, sent) = model.quit().0.step(ask());
        assert_eq!(sent, Some(Effect::Send(json!({"action":"quit"}))));
        assert_eq!(model.step(Event::Quit(Ok(()))).1, Some(Effect::Exit));
    }

    #[test]
    fn the_icon_stays_when_leaving_failed() {
        let model = Model::default().quit().0;
        let (model, effect) = model.step(Event::Quit(Err("DNS не вернулся".into())));
        assert!(effect.is_none() && !model.turn.changing());
        let menu = model.view(0).menu;
        assert!(menu.iter().any(|row| row.label == "Выйти из BezVPN"));
    }
}

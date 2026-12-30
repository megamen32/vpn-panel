//! What the tray is busy with. The engine has one configuration lock, so a
//! choice made during a change waits. Every group keeps its own last choice,
//! and a stop replaces them all. Every step gives the next state and what to
//! send to the client now, if anything.
use serde_json::Value;

pub fn is_stop(choice: &Value) -> bool {
    matches!(choice["action"].as_str(), Some("off" | "quit"))
        || (choice["action"] == "mode" && choice["value"] == "proxy")
        || (choice["action"] == "connection" && choice["value"] == "off")
}

/// A later choice of the same thing replaces the one that waits.
fn same_question(one: &Value, other: &Value) -> bool {
    one["action"] == other["action"] && one["group"] == other["group"]
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Turn {
    changing: bool,
    next: Vec<Value>,
}

impl Turn {
    pub fn changing(&self) -> bool {
        self.changing
    }
    pub fn choose(self, choice: &Value) -> (Self, Option<Value>) {
        if !self.accepts(choice) {
            return (self, None);
        }
        if !self.changing {
            let changing = true;
            return (Self { changing, ..self }, Some(choice.clone()));
        }
        let kept = self
            .next
            .into_iter()
            .filter(|waiting| !is_stop(choice) && !same_question(waiting, choice));
        let next = kept.chain([choice.clone()]).collect();
        (Self { next, ..self }, None)
    }
    /// The change ended. Another group's choice does not depend on how.
    pub fn changed(self) -> (Self, Option<Value>) {
        let mut waiting = self.next.into_iter();
        let start = waiting.next();
        let turn = Self {
            changing: start.is_some(),
            next: waiting.collect(),
        };
        (turn, start)
    }
    pub fn accepts(&self, choice: &Value) -> bool {
        !self.changing
            || !self.will_stop()
                && (is_stop(choice)
                    || matches!(choice["action"].as_str(), Some("group-endpoint" | "mode")))
    }
    pub fn will_stop(&self) -> bool {
        self.next.iter().any(is_stop)
    }
    pub fn says(&self) -> Option<&'static str> {
        match (self.changing, self.will_stop(), self.next.is_empty()) {
            (false, ..) => None,
            (_, true, _) => Some("Выключу после текущего изменения"),
            (_, _, false) => Some("Меняю… следующий выбор ждёт"),
            _ => Some("Меняю…"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn exit(group: &str, server: &str) -> Value {
        json!({"action":"group-endpoint","group":group,"value":server})
    }

    #[test]
    fn every_group_keeps_its_last_choice_until_the_change_ends() {
        let mode = json!({"action":"connection","value":"global"});
        let (turn, sent) = Turn::default().choose(&mode);
        assert_eq!(sent, Some(mode.clone()));
        assert!(!turn.accepts(&mode));
        let turn = [
            exit("claude", "us"),
            exit("main", "de"),
            exit("claude", "fi"),
        ]
        .iter()
        .fold(turn, |turn, choice| {
            let (turn, sent) = turn.choose(choice);
            assert!(sent.is_none());
            turn
        });
        assert_eq!(turn.says(), Some("Меняю… следующий выбор ждёт"));
        let (turn, first) = turn.changed();
        let (turn, second) = turn.changed();
        assert_eq!(first, Some(exit("main", "de")));
        assert_eq!(second, Some(exit("claude", "fi")));
        assert_eq!(turn.changed(), (Turn::default(), None));
    }

    #[test]
    fn a_stop_replaces_the_waiting_choices_and_nothing_overtakes_it() {
        let stop = json!({"action":"off"});
        let turn = Turn::default().choose(&exit("main", "fi")).0;
        let turn = turn.choose(&exit("claude", "de")).0.choose(&stop).0;
        assert!(turn.will_stop() && !turn.accepts(&exit("main", "us")) && !turn.accepts(&stop));
        let (turn, sent) = turn.choose(&exit("main", "us")).0.changed();
        assert_eq!(sent, Some(stop));
        assert_eq!(turn.changed(), (Turn::default(), None));
    }
}

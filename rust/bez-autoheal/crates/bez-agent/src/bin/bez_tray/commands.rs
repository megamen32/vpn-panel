//! The engine has one configuration lock. Keep only the last exit requested
//! behind a write. Stop supersedes that exit and cannot be overtaken.
use serde_json::Value;

pub fn is_stop(p: &Value) -> bool {
    p["action"] == "off" || (p["action"] == "connection" && p["value"] == "off")
}

pub fn is_probe(p: &Value) -> bool {
    matches!(p["action"].as_str(), Some("check" | "check-smart"))
}

pub fn pending(current: Option<&Value>, next: &Value) -> Option<Value> {
    if current.is_some_and(is_stop) {
        return current.cloned();
    }
    match next["action"].as_str() {
        Some(
            "endpoint" | "endpoint-auto-ping" | "endpoint-auto-speed" | "endpoint-auto-balanced",
        ) => Some(next.clone()),
        _ if is_stop(next) => Some(next.clone()),
        _ => current.cloned(),
    }
}

/// What the tray is busy with. Every step gives the next state and what to send
/// to the client now, if anything.
#[cfg(any(windows, test))]
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Turn {
    pub changing: bool,
    pub probing: bool,
    next: Option<Value>,
}
#[cfg(any(windows, test))]
impl Turn {
    /// A check of the exits changes nothing, so it runs beside a change.
    pub fn choose(self, choice: &Value) -> (Self, Option<Value>) {
        if !self.accepts(choice) {
            return (self, None);
        }
        if is_probe(choice) {
            let probing = true;
            return (Self { probing, ..self }, Some(choice.clone()));
        }
        if self.changing {
            let next = pending(self.next.as_ref(), choice);
            return (Self { next, ..self }, None);
        }
        let changing = true;
        (Self { changing, ..self }, Some(choice.clone()))
    }
    /// After a failure the person looks first, but a stop is a stop.
    pub fn changed(self, failed: bool) -> (Self, Option<Value>) {
        let start = self.next.filter(|next| is_stop(next) || !failed);
        let turn = Self {
            changing: start.is_some(),
            probing: self.probing,
            next: None,
        };
        (turn, start)
    }
    pub fn probed(self) -> Self {
        let probing = false;
        Self { probing, ..self }
    }
    pub fn accepts(&self, choice: &Value) -> bool {
        if is_probe(choice) {
            return !self.probing;
        }
        !self.changing || !self.will_stop() && pending(None, choice).is_some()
    }
    pub fn will_stop(&self) -> bool {
        self.next.as_ref().is_some_and(is_stop)
    }
    pub fn says(&self) -> Option<&'static str> {
        self.next.as_ref().map(|_| match self.will_stop() {
            true => "Выключу после текущего изменения",
            false => "Следом сменю выход",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn stop_wins_over_both_earlier_and_later_choices() {
        let first = json!({"action":"endpoint","value":"fi"});
        let last = json!({"action":"endpoint","value":"us"});
        let stop = json!({"action":"off"});
        assert_eq!(pending(Some(&first), &last), Some(last.clone()));
        assert_eq!(pending(Some(&first), &stop), Some(stop.clone()));
        assert_eq!(pending(Some(&stop), &last), Some(stop));
        assert!(is_probe(&json!({"action":"check-smart"})));
        assert_eq!(pending(None, &json!({"action":"check"})), None);
    }

    #[test]
    fn a_choice_waits_for_the_change_and_a_check_does_not() {
        let exit = |tag: &str| json!({"action":"endpoint","value":tag});
        let mode = json!({"action":"connection","value":"global"});
        let stop = json!({"action":"connection","value":"off"});
        let check = json!({"action":"check"});
        let (turn, sent) = Turn::default().choose(&mode);
        assert_eq!(sent, Some(mode.clone()));
        assert!(!turn.accepts(&mode) && turn.accepts(&exit("fi")) && turn.accepts(&stop));
        // A check runs beside the change, but one at a time.
        let (turn, sent) = turn.choose(&check);
        assert_eq!(sent, Some(check.clone()));
        assert_eq!(turn.clone().choose(&check), (turn.clone(), None));
        // The last exit waits and runs after a success, not after a failure.
        let turn = turn.choose(&exit("fi")).0.choose(&exit("us")).0;
        assert_eq!(turn.says(), Some("Следом сменю выход"));
        let (after, sent) = turn.clone().changed(false);
        assert_eq!(sent, Some(exit("us")));
        assert!(after.changing && after.probing && after.says().is_none());
        let (failed, sent) = turn.clone().changed(true);
        assert!(sent.is_none() && !failed.changing && failed.probing);
        assert!(!failed.probed().probing);
        // Nothing overtakes a stop, and a failure before it does not cancel it.
        let turn = turn.choose(&stop).0;
        assert!(turn.will_stop() && !turn.accepts(&exit("fi")) && !turn.accepts(&stop));
        let (turn, sent) = turn.choose(&exit("fi")).0.changed(true);
        assert_eq!(sent, Some(stop));
        assert_eq!(turn.probed().changed(false), (Turn::default(), None));
    }
}

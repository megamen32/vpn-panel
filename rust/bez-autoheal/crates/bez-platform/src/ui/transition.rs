//! Stages of a connection change, shared by the CLI, the web UI and the tray.
//!
//! Everything here is pure: callers pass the clock and persist the value.
//! While a change runs, readback of the OS state can be momentarily
//! inconsistent; the UI shows the stage instead of an unknown state.
use serde::{Deserialize, Serialize};

/// A change that has not reported for this long is no longer shown.
pub const ACTIVE_TIMEOUT_MS: u64 = 180_000;
/// A finished change stays visible this long so the result can be read.
pub const RESULT_VISIBLE_MS: u64 = 8_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Stage {
    Disconnecting,
    Switching,
    Connecting,
    Verifying,
    Ready,
    Failed,
}

impl Stage {
    pub fn terminal(self) -> bool {
        matches!(self, Self::Ready | Self::Failed)
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::Disconnecting => "Отключение",
            Self::Switching => "Переключение",
            Self::Connecting => "Подключение",
            Self::Verifying => "Проверка",
            Self::Ready => "Готово",
            Self::Failed => "Ошибка",
        }
    }
    /// Short form for the menu bar title.
    pub fn short(self) -> &'static str {
        match self {
            Self::Disconnecting => "Откл…",
            Self::Switching => "Смена…",
            Self::Connecting => "Подкл…",
            Self::Verifying => "Проверка…",
            Self::Ready => "Готово",
            Self::Failed => "!",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Transition {
    pub action: String,
    pub target: String,
    pub stage: Stage,
    pub plan: Vec<Stage>,
    pub owner: u32,
    pub started_at_unix_ms: u64,
    pub updated_at_unix_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// The stage that was running when the change failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failed_at: Option<Stage>,
}

/// Which native commands change the connection, as (action, target).
pub fn classify(args: &[&str]) -> Option<(&'static str, String)> {
    match args {
        ["off"] | ["connection" | "tray-connection", "off"] | ["vpn", "off"] => {
            Some(("connection", "off".into()))
        }
        ["connection" | "tray-connection", mode, ..] => Some(("connection", (*mode).into())),
        ["vpn", "on", ..] => Some(("connection", "vpn".into())),
        ["endpoint", "auto", ..] => Some(("endpoint", "auto".into())),
        ["endpoint", "group", _, choice] => Some(("endpoint", (*choice).into())),
        ["endpoint", name] if !matches!(*name, "status" | "list") => {
            Some(("endpoint", (*name).into()))
        }
        ["mode", "proxy"] => Some(("connection", "local".into())),
        ["mode", mode] => Some(("routing", (*mode).into())),
        ["profile", profile, ..] => Some(("routing", (*profile).into())),
        [profile @ ("smart" | "all" | "full" | "ru" | "custom" | "except-cn" | "except-ir"), ..]
            if args.get(1).is_none_or(|flag| {
                flag.starts_with("--") || *flag == "local" || *flag == "global"
            }) =>
        {
            Some(("routing", (*profile).into()))
        }
        ["exit-country", _, country, ..] => Some(("exit-country", (*country).into())),
        ["proxy-mode", mode] => Some(("proxy-mode", (*mode).into())),
        _ => None,
    }
}

/// The stages a change goes through, in order.
pub fn plan(action: &str, target: &str) -> Vec<Stage> {
    match (action, target) {
        ("connection", "off") => vec![Stage::Disconnecting, Stage::Verifying, Stage::Ready],
        ("connection", _) => vec![
            Stage::Disconnecting,
            Stage::Connecting,
            Stage::Verifying,
            Stage::Ready,
        ],
        _ => vec![
            Stage::Switching,
            Stage::Connecting,
            Stage::Verifying,
            Stage::Ready,
        ],
    }
}

pub fn begin(action: &str, target: &str, owner: u32, now: u64) -> Transition {
    let plan = plan(action, target);
    Transition {
        action: action.into(),
        target: target.into(),
        stage: plan[0],
        plan,
        owner,
        started_at_unix_ms: now,
        updated_at_unix_ms: now,
        error: None,
        failed_at: None,
    }
}

/// Moves forward only: a stage that is already passed, or any change after
/// the result, leaves the transition as it is.
pub fn advance(transition: Transition, stage: Stage, now: u64) -> Transition {
    let position = |value: Stage| transition.plan.iter().position(|s| *s == value);
    let forward = match (position(transition.stage), position(stage)) {
        (Some(current), Some(next)) => next > current,
        _ => false,
    };
    if transition.stage.terminal() || stage.terminal() || !forward {
        return Transition {
            updated_at_unix_ms: now.max(transition.updated_at_unix_ms),
            ..transition
        };
    }
    Transition {
        stage,
        updated_at_unix_ms: now,
        ..transition
    }
}

pub fn finish(transition: Transition, result: Result<(), String>, now: u64) -> Transition {
    match result {
        Ok(()) => Transition {
            stage: Stage::Ready,
            updated_at_unix_ms: now,
            error: None,
            ..transition
        },
        Err(error) => Transition {
            failed_at: Some(transition.stage).filter(|stage| !stage.terminal()),
            stage: Stage::Failed,
            updated_at_unix_ms: now,
            error: Some(error.chars().take(240).collect()),
            ..transition
        },
    }
}

pub fn visible(transition: &Transition, now: u64) -> bool {
    let age = now.saturating_sub(transition.updated_at_unix_ms);
    transition.updated_at_unix_ms <= now.saturating_add(5_000)
        && if transition.stage.terminal() {
            age < RESULT_VISIBLE_MS
        } else {
            age < ACTIVE_TIMEOUT_MS
        }
}

pub fn active(transition: &Transition, now: u64) -> bool {
    !transition.stage.terminal() && visible(transition, now)
}

fn target_label(action: &str, target: &str) -> String {
    let mode = |value: &str| match value {
        "off" => "выключение".to_owned(),
        "local" => "локальный прокси".to_owned(),
        "global" | "http" | "socks" => "системный прокси".to_owned(),
        "vpn" => "VPN".to_owned(),
        "smart-dns" => "Smart DNS".to_owned(),
        other => other.to_owned(),
    };
    match action {
        "connection" => format!("Режим: {}", mode(target)),
        "endpoint" if target == "auto" => "Выход: авто".into(),
        "endpoint" => format!("Выход: {target}"),
        "routing" => format!("Маршрутизация: {target}"),
        "exit-country" => format!("Страна выхода: {}", target.to_uppercase()),
        "proxy-mode" => format!("Вид прокси: {}", target.to_uppercase()),
        _ => target.to_owned(),
    }
}

/// One-line status, e.g. "BezVPN: Подключение — Режим: VPN".
pub fn status_label(transition: &Transition) -> String {
    match (&transition.stage, &transition.error) {
        (Stage::Failed, Some(error)) => format!("BezVPN: ошибка смены — {error}"),
        (stage, _) => format!(
            "BezVPN: {} — {}",
            stage.label(),
            target_label(&transition.action, &transition.target)
        ),
    }
}

/// The JSON view for the web UI and the tray.
pub fn view(transition: &Transition, now: u64) -> serde_json::Value {
    let reached = transition.failed_at.unwrap_or(transition.stage);
    let current = transition
        .plan
        .iter()
        .position(|stage| *stage == reached)
        .unwrap_or(0);
    let steps = transition
        .plan
        .iter()
        .enumerate()
        .map(|(index, stage)| {
            let state = if transition.stage == Stage::Failed {
                match index.cmp(&current) {
                    std::cmp::Ordering::Less => "done",
                    std::cmp::Ordering::Equal => "failed",
                    std::cmp::Ordering::Greater => "pending",
                }
            } else if index < current || transition.stage == Stage::Ready {
                "done"
            } else if index == current {
                "current"
            } else {
                "pending"
            };
            serde_json::json!({"stage":stage,"label":stage.label(),"state":state})
        })
        .collect::<Vec<_>>();
    serde_json::json!({
        "action": transition.action,
        "target": transition.target,
        "stage": transition.stage,
        "stageLabel": transition.stage.label(),
        "short": transition.stage.short(),
        "title": target_label(&transition.action, &transition.target),
        "statusLabel": status_label(transition),
        "active": active(transition, now),
        "error": transition.error,
        "steps": steps,
        "startedAtUnixMs": transition.started_at_unix_ms,
        "updatedAtUnixMs": transition.updated_at_unix_ms,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_only_commands_that_change_the_connection() {
        assert_eq!(
            classify(&["connection", "vpn"]),
            Some(("connection", "vpn".into()))
        );
        assert_eq!(classify(&["off"]), Some(("connection", "off".into())));
        assert_eq!(
            classify(&["endpoint", "de-hysteria2"]),
            Some(("endpoint", "de-hysteria2".into()))
        );
        assert_eq!(
            classify(&["endpoint", "auto", "leastping"]),
            Some(("endpoint", "auto".into()))
        );
        assert_eq!(
            classify(&["smart", "--local"]),
            Some(("routing", "smart".into()))
        );
        assert_eq!(
            classify(&["exit-country", "smart", "de", "us"]),
            Some(("exit-country", "de".into()))
        );
        assert_eq!(classify(&["endpoint", "status"]), None);
        assert_eq!(classify(&["status"]), None);
        assert_eq!(classify(&["custom", "show"]), None);
        assert_eq!(classify(&["proxy-mode"]), None);
    }

    #[test]
    fn stages_only_move_forward_and_stop_at_the_result() {
        let t = begin("connection", "vpn", 7, 1_000);
        assert_eq!(t.stage, Stage::Disconnecting);
        let t = advance(t, Stage::Connecting, 2_000);
        assert_eq!(t.stage, Stage::Connecting);
        let t = advance(t, Stage::Disconnecting, 2_500);
        assert_eq!(t.stage, Stage::Connecting, "never goes back");
        let t = advance(t, Stage::Switching, 2_600);
        assert_eq!(
            t.stage,
            Stage::Connecting,
            "stage outside the plan is ignored"
        );
        let t = advance(t, Stage::Verifying, 3_000);
        let done = finish(t.clone(), Ok(()), 4_000);
        assert_eq!(done.stage, Stage::Ready);
        assert_eq!(
            advance(done.clone(), Stage::Connecting, 4_100).stage,
            Stage::Ready
        );
        let failed = finish(t, Err("x".repeat(500)), 4_000);
        assert_eq!(failed.stage, Stage::Failed);
        assert_eq!(failed.error.as_ref().map(String::len), Some(240));
    }

    #[test]
    fn results_fade_and_stalled_changes_expire() {
        let t = begin("endpoint", "auto", 7, 1_000);
        assert!(active(&t, 1_000 + ACTIVE_TIMEOUT_MS - 1));
        assert!(!visible(&t, 1_000 + ACTIVE_TIMEOUT_MS));
        let done = finish(t, Ok(()), 2_000);
        assert!(visible(&done, 2_000 + RESULT_VISIBLE_MS - 1));
        assert!(!active(&done, 2_001));
        assert!(!visible(&done, 2_000 + RESULT_VISIBLE_MS));
        let future = Transition {
            updated_at_unix_ms: 100_000,
            ..begin("endpoint", "x", 1, 100_000)
        };
        assert!(!visible(&future, 1_000), "a clock jump back hides it");
    }

    #[test]
    fn view_lists_steps_with_progress() {
        let t = advance(begin("connection", "vpn", 7, 0), Stage::Connecting, 1);
        let value = view(&t, 2);
        assert_eq!(value["stage"], "connecting");
        assert_eq!(value["statusLabel"], "BezVPN: Подключение — Режим: VPN");
        let states = value["steps"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["state"].as_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(states, ["done", "current", "pending", "pending"]);
        let failed = view(&finish(t, Err("нет сети".into()), 3), 4);
        let states = failed["steps"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["state"].as_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(states, ["done", "failed", "pending", "pending"]);
        assert_eq!(failed["statusLabel"], "BezVPN: ошибка смены — нет сети");
    }
}

//! Tells in plain words what the automatic choice of the server is doing.
//!
//! An empty chart must never be a riddle: either a measurement is running, or
//! it is known when the next one comes, or it is said why there is none.
use serde::Serialize;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Tone {
    Good,
    Waiting,
    Trouble,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ChoiceStatus {
    pub tone: Tone,
    pub title: String,
    pub detail: String,
    /// The text of the program itself, for a report and not for reading.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub technical: Option<String>,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Facts<'a> {
    pub running: bool,
    /// The person left the choice of the server to the client.
    pub automatic: bool,
    /// Background measurements are allowed in the settings.
    pub enabled: bool,
    pub measuring: bool,
    /// `status` of the latest round and the words that came with it.
    pub round: Option<&'a str>,
    pub round_detail: Option<&'a str>,
    /// `status` of the decision about the shown group of sites.
    pub decision: Option<&'a str>,
}

fn status(tone: Tone, title: &str, detail: &str) -> ChoiceStatus {
    ChoiceStatus {
        tone,
        title: title.into(),
        detail: detail.into(),
        technical: None,
    }
}
/// Why a round ended without a decision.
fn why(detail: &str) -> &'static str {
    let has = |part: &str| detail.contains(part);
    if has("runtime lock") || has("другой раунд") {
        "Помешала другая операция BezVPN. Попробуем ещё раз сами."
    } else if has("изменились") || has("changed") {
        "Во время замера сменилась сеть или настройки. Попробуем ещё раз сами."
    } else if has("сеть") || has("network") {
        "Не удалось понять, к какой сети подключён компьютер. Попробуем ещё раз сами."
    } else {
        "Что-то пошло не так. Попробуем ещё раз сами."
    }
}
fn decided(decision: &str) -> Option<ChoiceStatus> {
    use Tone::{Good, Trouble, Waiting};
    let (tone, title, detail) = match decision {
        "hold" => (Good, "Сервер выбран", "Auto оставил текущий маршрут."),
        "confirmed" | "switched" => (
            Good,
            "Перешли на сервер получше",
            "Он ответил быстрее прежнего.",
        ),
        "recovered" => (Good, "Связь восстановилась", "Сервер снова отвечает."),
        "checking" => (
            Waiting,
            "Проверяем текущий сервер",
            "Решение будет после следующего замера.",
        ),
        "interrupted" => (
            Waiting,
            "Остались на прежнем сервере",
            "Смена сервера прервалась. Попробуем ещё раз сами.",
        ),
        "confirm-next" => (
            Waiting,
            "Нашёлся сервер получше",
            "Перейдём на него, если следующий замер это подтвердит.",
        ),
        "comparison-hold" => (
            Good,
            "Сервер выбран",
            "Другой сервер показался быстрее, но проверка этого не подтвердила.",
        ),
        "cooldown" | "deferred" => (
            Waiting,
            "Сервер пока не меняем",
            "Недавно его уже меняли. Проверим снова в следующий раз.",
        ),
        "preflight-failed" | "rollback" => (
            Good,
            "Остались на прежнем сервере",
            "Другой сервер не прошёл последнюю проверку.",
        ),
        "rollback-failed" => (
            Trouble,
            "Смена сервера не завершилась",
            "Нажмите «Починить» вверху страницы.",
        ),
        "unavailable" => (
            Trouble,
            "Подходящий сервер не подтверждён",
            "Попробуем ещё раз сами.",
        ),
        "manual" | "superseded" => (Good, "Сервер выбрали вы", "BezVPN не меняет его сам."),
        _ => return None,
    };
    Some(status(tone, title, detail))
}

/// Keep historical decisions separate from the current network's status.
pub fn check_fresh(at: f64, now: f64) -> bool {
    (0.0..=1200.0).contains(&(now - at))
}

pub fn decision_warning(same_network: bool, at: Option<f64>, now: f64) -> Option<&'static str> {
    if !same_network {
        Some("Сеть изменилась или не определена. Прежняя проверка не относится к текущей сети.")
    } else if !at.is_some_and(|time| check_fresh(time, now)) {
        Some("Проверка устарела или её время неизвестно. Нужен новый замер.")
    } else {
        None
    }
}

pub fn choice_status(facts: &Facts<'_>) -> ChoiceStatus {
    use Tone::{Good, Trouble, Waiting};
    if !facts.running {
        return status(
            Waiting,
            "Замеров пока нет",
            "Они начнутся, когда BezVPN подключится.",
        );
    }
    if !facts.automatic {
        return status(
            Good,
            "Сервер выбрали вы",
            "BezVPN не меняет его сам, но продолжает измерять остальные.",
        );
    }
    if !facts.enabled {
        return status(
            Waiting,
            "Сервер сам не меняется",
            "Фоновые проверки выключены в расширенных настройках.",
        );
    }
    let decision = facts.decision.and_then(decided);
    if facts.measuring {
        return decision.unwrap_or_else(|| {
            status(
                Waiting,
                "Идёт замер серверов",
                "Результат появится здесь через минуту или две.",
            )
        });
    }
    if let Some(decision) = decision {
        return decision;
    }
    match facts.round {
        None | Some("idle" | "checking") => status(
            Waiting,
            "Первый замер скоро начнётся",
            "Результат появится здесь через несколько минут.",
        ),
        Some("off" | "paused") => status(
            Waiting,
            "Замеры приостановлены",
            "Они продолжатся, когда BezVPN подключится.",
        ),
        Some(_) => ChoiceStatus {
            technical: facts.round_detail.map(str::to_owned),
            ..status(
                Trouble,
                "Последний замер не получился",
                why(facts.round_detail.unwrap_or_default()),
            )
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn old_checks_do_not_describe_the_current_connection() {
        assert!(decision_warning(false, Some(99.), 100.)
            .unwrap()
            .contains("Сеть"));
        assert!(decision_warning(true, Some(1.), 1202.).is_some());
        assert!(decision_warning(true, None, 100.).is_some());
        assert_eq!(decision_warning(true, Some(1.), 1201.), None);
    }

    const READY: Facts<'static> = Facts {
        running: true,
        automatic: true,
        enabled: true,
        measuring: false,
        round: None,
        round_detail: None,
        decision: None,
    };

    #[test]
    fn a_failed_round_is_never_shown_as_waiting() {
        let shown = choice_status(&Facts {
            round: Some("error"),
            round_detail: Some("another BezVPN operation owns the runtime lock"),
            ..READY
        });
        assert_eq!(shown.tone, Tone::Trouble);
        assert!(shown.detail.contains("другая операция"));
        assert!(shown.technical.unwrap().contains("runtime lock"));
        let shown = choice_status(&Facts {
            round: Some("unknown"),
            decision: Some("unknown"),
            ..READY
        });
        assert_eq!(shown.title, "Последний замер не получился");
    }

    #[test]
    fn every_empty_state_says_what_comes_next() {
        for (facts, title) in [
            (
                Facts {
                    running: false,
                    ..READY
                },
                "Замеров пока нет",
            ),
            (
                Facts {
                    automatic: false,
                    ..READY
                },
                "Сервер выбрали вы",
            ),
            (
                Facts {
                    enabled: false,
                    ..READY
                },
                "Сервер сам не меняется",
            ),
            (
                Facts {
                    measuring: true,
                    ..READY
                },
                "Идёт замер серверов",
            ),
            (READY, "Первый замер скоро начнётся"),
        ] {
            let shown = choice_status(&facts);
            assert_eq!(shown.title, title);
            assert!(!shown.detail.is_empty());
        }
    }

    #[test]
    fn a_decision_stays_visible_while_the_next_round_runs() {
        let shown = choice_status(&Facts {
            measuring: true,
            decision: Some("hold"),
            ..READY
        });
        assert_eq!(shown.title, "Сервер выбран");
        assert_eq!(shown.tone, Tone::Good);
    }
}

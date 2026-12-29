//! What the button "Сделать хорошо" says when it is done, and when it goes on.
use serde_json::Value;

/// How a server answered in the round that chose between the two.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Seen {
    pub latency_ms: Option<f64>,
    pub speed_mbps: Option<f64>,
}
/// A confirmed change of one group of sites; names are written for a person.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Move {
    pub from: String,
    pub to: String,
    pub before: Seen,
    pub after: Seen,
}

const MAX_ROUNDS: usize = 3;

/// Whether the round really compared servers and was not cut short.
fn compared(receipt: &Value) -> bool {
    matches!(
        receipt["status"].as_str(),
        Some("healthy" | "repaired" | "limited" | "degraded")
    )
}

/// A better server must win twice, so an open vote deserves its second round
/// now instead of in five minutes. Without a winner the first time, one more
/// round meets the current server with another rival.
pub fn another_round(receipt: &Value, done: usize, moved: bool) -> bool {
    let open = receipt["decisions"]
        .as_object()
        .into_iter()
        .flatten()
        .any(|(_, row)| matches!(row["status"].as_str(), Some("confirm-next" | "deferred")));
    compared(receipt) && done < MAX_ROUNDS && (open || (!moved && done < 2))
}

/// The confirmed changes of one round. `previous` gives the server a group used
/// before the round and `name` writes it for a person.
pub fn moves(
    receipt: &Value,
    previous: impl Fn(&str) -> Option<String>,
    name: impl Fn(&str) -> String,
) -> Vec<Move> {
    let seen = |group: &str, id: &str| {
        let row = receipt["checks"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|row| row["group"] == group && row["endpoint"] == id);
        Seen {
            latency_ms: row.and_then(|row| {
                row["serviceLatencyMs"]
                    .as_f64()
                    .or(row["latencyMs"].as_f64())
            }),
            speed_mbps: row.and_then(|row| row["speedMbps"].as_f64()),
        }
    };
    receipt["decisions"]
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(_, row)| row["status"] == "confirmed")
        .filter_map(|(group, row)| {
            let to = row["active"].as_str()?;
            let from = previous(group).filter(|from| from != to)?;
            Some(Move {
                before: seen(group, &from),
                after: seen(group, to),
                from: name(&from),
                to: name(to),
            })
        })
        .collect()
}

pub fn verdict(automatic: bool, receipt: &Value, moves: &[Move]) -> String {
    if !automatic {
        return "Сервер вы выбрали сами, поэтому его не меняем.".into();
    }
    let Some(first) = moves.first() else {
        if !compared(receipt) {
            return "Сравнить серверы не удалось, текущий работает. Попробуйте ещё раз.".into();
        }
        return "Оставили текущий сервер: заметно лучше в этой сети не нашли.".into();
    };
    let numbers = [
        change(
            "ответ",
            first.before.latency_ms,
            first.after.latency_ms,
            "мс",
        ),
        change(
            "загрузка",
            first.before.speed_mbps,
            first.after.speed_mbps,
            "Мбит/с",
        ),
    ]
    .into_iter()
    .flatten()
    .collect::<Vec<_>>()
    .join(", ");
    let colon = if numbers.is_empty() { "" } else { ": " };
    let more = if moves.len() > 1 {
        " Для других групп сайтов тоже выбрали сервер получше."
    } else {
        ""
    };
    format!(
        "Перешли с «{}» на «{}»{colon}{numbers}.{more}",
        first.from, first.to
    )
}
fn change(what: &str, before: Option<f64>, after: Option<f64>, unit: &str) -> Option<String> {
    Some(format!(
        "{what} {} → {} {unit}",
        number(before?),
        number(after?)
    ))
}
fn number(value: f64) -> String {
    if value < 10.0 && value.fract() != 0.0 {
        format!("{value:.1}").replace('.', ",")
    } else {
        format!("{value:.0}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn receipt(status: &str) -> Value {
        json!({"status":"healthy","decisions":{"main":{"status":status,"active":"fi","candidate":"fi"}},
            "checks":[{"group":"other","endpoint":"de","latencyMs":1},
                {"group":"main","endpoint":"de","latencyMs":480,"speedMbps":0.64},
                {"group":"main","endpoint":"fi","latencyMs":120,"speedMbps":35.2}]})
    }

    #[test]
    fn a_vote_gets_its_second_round_at_once_and_the_button_always_ends() {
        assert!(another_round(&receipt("confirm-next"), 1, false));
        assert!(another_round(&receipt("confirm-next"), 2, true));
        assert!(!another_round(&receipt("confirm-next"), 3, false));
        assert!(another_round(&receipt("hold"), 1, false));
        assert!(!another_round(&receipt("hold"), 2, false));
        assert!(!another_round(&receipt("confirmed"), 1, true));
        for status in ["superseded", "busy", "rollback-failed", "off"] {
            assert!(!another_round(&json!({ "status": status }), 1, false));
        }
    }

    #[test]
    fn the_answer_names_both_servers_and_what_changed() {
        let name = |id: &str| match id {
            "de" => "Германия".to_owned(),
            _ => "Финляндия".to_owned(),
        };
        let found = moves(&receipt("confirmed"), |_| Some("de".into()), name);
        assert_eq!(
            verdict(true, &receipt("confirmed"), &found),
            "Перешли с «Германия» на «Финляндия»: ответ 480 → 120 мс, загрузка 0,6 → 35 Мбит/с."
        );
        assert!(moves(&receipt("confirm-next"), |_| Some("de".into()), name).is_empty());
        // Fixing the same server in place is no change for the person.
        assert!(moves(&receipt("confirmed"), |_| Some("fi".into()), name).is_empty());
    }

    #[test]
    fn nothing_is_promised_without_a_change() {
        assert!(verdict(true, &receipt("hold"), &[]).starts_with("Оставили текущий сервер"));
        assert!(verdict(false, &Value::Null, &[]).starts_with("Сервер вы выбрали сами"));
        assert!(verdict(true, &json!({"status":"busy"}), &[])
            .starts_with("Сравнить серверы не удалось"));
        let bare = Move {
            from: "A".into(),
            to: "B".into(),
            ..Move::default()
        };
        assert_eq!(
            verdict(true, &receipt("confirmed"), &[bare]),
            "Перешли с «A» на «B»."
        );
    }
}

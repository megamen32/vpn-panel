//! One presentation for the existing Happ announcement and the board.
use base64::{engine::general_purpose::STANDARD, Engine};
use chrono::NaiveDate;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;

const MOSCOW_OFFSET_MS: i64 = 3 * 60 * 60 * 1000;
const DAY_MS: i64 = 24 * 60 * 60 * 1000;

#[derive(Default, Deserialize)]
#[serde(default)]
struct Gift {
    name: Option<String>,
    hints: Vec<String>,
    signature: Option<String>,
    festive_through: Option<String>,
}

#[derive(Serialize)]
struct Presentation<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    greeting: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    hint: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    signature: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    festive_until_ms: Option<i64>,
}

pub struct Headers<'a> {
    pub title: Cow<'static, str>,
    pub announce: Cow<'a, str>,
    pub board: Option<String>,
}

fn line(value: &str, max_chars: usize) -> Option<&str> {
    let clean = value.trim();
    (!clean.is_empty()
        && !value.chars().any(char::is_control)
        && clean.chars().count() <= max_chars)
        .then_some(clean)
}

fn end_of_festivity(date: &str) -> Option<i64> {
    let parsed = date.parse::<NaiveDate>().ok()?;
    (date.len() == 10 && parsed.to_string() == date).then_some(())?;
    Some(
        parsed
            .succ_opt()?
            .and_hms_opt(0, 0, 0)?
            .and_utc()
            .timestamp_millis()
            - MOSCOW_OFFSET_MS,
    )
}

fn present(gift: &Gift, now_ms: i64) -> Option<Presentation<'_>> {
    let festive_until_ms = gift
        .festive_through
        .as_deref()
        .and_then(end_of_festivity)
        .filter(|&until| now_ms < until);
    let name = gift.name.as_deref().and_then(|value| line(value, 80));
    let greeting = match (festive_until_ms.is_some(), name) {
        (true, Some(name)) => Some(format!("С Новым годом, {name}!")),
        (true, None) => Some("С Новым годом!".to_owned()),
        (false, Some(name)) => Some(format!("Привет, {name}!")),
        (false, None) => None,
    };
    let hints: Vec<_> = gift
        .hints
        .iter()
        .take(14)
        .filter_map(|value| line(value, 160))
        .collect();
    let moscow_day = now_ms.saturating_add(MOSCOW_OFFSET_MS).div_euclid(DAY_MS);
    let hint =
        (!hints.is_empty()).then(|| hints[moscow_day.rem_euclid(hints.len() as i64) as usize]);
    let signature = gift.signature.as_deref().and_then(|value| line(value, 80));

    (greeting.is_some() || hint.is_some() || signature.is_some()).then_some(Presentation {
        greeting,
        hint,
        signature,
        festive_until_ms,
    })
}

fn encoded(bytes: impl AsRef<[u8]>) -> String {
    format!("base64:{}", STANDARD.encode(bytes))
}

/// Use the existing bytes unchanged unless there is effective gift copy.
pub fn headers<'a>(
    account_data: Option<&str>,
    now_ms: i64,
    legacy_announce: &'a str,
    for_board: bool,
) -> Headers<'a> {
    let gift = account_data.and_then(|data| serde_json::from_str::<Gift>(data).ok());
    let Some(view) = gift.as_ref().and_then(|gift| present(gift, now_ms)) else {
        return Headers {
            title: "BezVPN".into(),
            announce: legacy_announce.into(),
            board: None,
        };
    };
    let signature = view.signature.map(|value| format!("— {value}"));
    let announce = [view.greeting.as_deref(), view.hint, signature.as_deref()]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join("\n");
    Headers {
        title: if view.festive_until_ms.is_some() {
            encoded("🎄 BezVPN").into()
        } else {
            "BezVPN".into()
        },
        announce: encoded(announce).into(),
        board: for_board
            .then(|| serde_json::to_vec(&view).ok().map(encoded))
            .flatten(),
    }
}

#[cfg(test)]
mod tests;

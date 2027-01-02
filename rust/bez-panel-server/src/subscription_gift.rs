//! One presentation for the existing Happ announcement and the board.
use base64::{engine::general_purpose::STANDARD, Engine};
use chrono::NaiveDate;
use rand::{rngs::StdRng, Rng, SeedableRng};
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

pub struct GiftView {
    name: Option<String>,
    hint: Option<String>,
    signature: Option<String>,
    festive_until_ms: Option<i64>,
}

impl GiftView {
    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }
}

#[derive(Serialize)]
struct Presentation<'a> {
    greeting: &'a str,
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

fn moscow_day(now_ms: i64) -> i64 {
    now_ms.saturating_add(MOSCOW_OFFSET_MS).div_euclid(DAY_MS)
}

/// Reuse the ordinary renderer's selection, consistently across subscription formats.
pub fn draws(account_id: i64, now_ms: i64) -> [f64; 4] {
    let seed = (account_id as u64).rotate_left(32) ^ moscow_day(now_ms) as u64;
    StdRng::seed_from_u64(seed).gen()
}

pub fn prepare(account_data: Option<&str>, now_ms: i64) -> Option<GiftView> {
    let gift: Gift = serde_json::from_str(account_data?).ok()?;
    let festive_until_ms = gift
        .festive_through
        .as_deref()
        .and_then(end_of_festivity)
        .filter(|&until| now_ms < until);
    let name = gift.name.as_deref().and_then(|value| line(value, 80));
    let hints: Vec<_> = gift
        .hints
        .iter()
        .take(14)
        .filter_map(|value| line(value, 160))
        .collect();
    let hint = (!hints.is_empty())
        .then(|| hints[moscow_day(now_ms).rem_euclid(hints.len() as i64) as usize]);
    let signature = gift.signature.as_deref().and_then(|value| line(value, 80));

    (name.is_some() || hint.is_some() || signature.is_some() || festive_until_ms.is_some())
        .then_some(GiftView {
            name: name.map(str::to_owned),
            hint: hint.map(str::to_owned),
            signature: signature.map(str::to_owned),
            festive_until_ms,
        })
}

fn encoded(bytes: impl AsRef<[u8]>) -> String {
    format!("base64:{}", STANDARD.encode(bytes))
}

fn standard_headers(legacy_announce: &str) -> Headers<'_> {
    Headers {
        title: "BezVPN".into(),
        announce: legacy_announce.into(),
        board: None,
    }
}

/// Use the existing bytes unchanged unless there is effective gift presentation.
pub fn headers<'a>(
    gift: Option<&GiftView>,
    legacy_announce: &'a str,
    for_board: bool,
) -> Headers<'a> {
    let Some(gift) = gift else {
        return standard_headers(legacy_announce);
    };
    let Some(greeting) = legacy_announce
        .strip_prefix("base64:")
        .and_then(|value| STANDARD.decode(value).ok())
        .and_then(|bytes| String::from_utf8(bytes).ok())
    else {
        return standard_headers(legacy_announce);
    };
    let view = Presentation {
        greeting: &greeting,
        hint: gift.hint.as_deref(),
        signature: gift.signature.as_deref(),
        festive_until_ms: gift.festive_until_ms,
    };
    let signature = view.signature.map(|value| format!("— {value}"));
    let announce = [Some(view.greeting), view.hint, signature.as_deref()]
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

use super::*;
use serde_json::json;

fn plain(value: &str) -> String {
    String::from_utf8(
        STANDARD
            .decode(value.strip_prefix("base64:").unwrap())
            .unwrap(),
    )
    .unwrap()
}

const EXISTING: &str = "base64:SGVsbG8=";
const LAST_MS: i64 = 1798750799999; // 2026-12-31 23:59:59.999 in Moscow.

fn gift_headers(data: Option<&str>, now: i64, board: bool) -> Headers<'static> {
    headers(prepare(data, now).as_ref(), EXISTING, board)
}

#[test]
fn absent_empty_and_bad_values_preserve_exact_existing_happ_headers() {
    for data in [
        None,
        Some("null"),
        Some("{}"),
        Some("[]"),
        Some(r#"{"name":" ", "hints":[""], "signature":" ", "festive_through":"invalid"}"#),
    ] {
        let wire = gift_headers(data, LAST_MS, true);
        assert_eq!(wire.title.as_bytes(), b"BezVPN");
        assert_eq!(wire.announce.as_bytes(), b"base64:SGVsbG8=");
        assert!(wire.board.is_none());
    }
}

#[test]
fn happ_reuses_announce_and_title_and_board_gets_the_same_copy() {
    let source = json!({
        "name":" Тест ", "hints":["Откройте страницу устройства."],
        "signature":"Тестовая подпись", "festive_through":"2026-12-31"
    })
    .to_string();
    let wire = gift_headers(Some(&source), LAST_MS, true);
    assert_eq!(plain(&wire.title), "🎄 BezVPN");
    assert_eq!(
        plain(&wire.announce),
        "Hello\nОткройте страницу устройства.\n— Тестовая подпись"
    );
    let board: serde_json::Value = serde_json::from_str(&plain(&wire.board.unwrap())).unwrap();
    assert_eq!(
        board,
        json!({
            "greeting":"Hello", "hint":"Откройте страницу устройства.",
            "signature":"Тестовая подпись", "festive_until_ms":LAST_MS + 1
        })
    );
    let from_happ = gift_headers(Some(&source), LAST_MS, false);
    assert_eq!(from_happ.announce, wire.announce);
    assert!(from_happ.board.is_none());
}

#[test]
fn moscow_midnight_ends_the_theme_and_rotates_the_tip() {
    let source = r#"{"name":"Тест","hints":["один","два"],"festive_through":"2026-12-31"}"#;
    let before = gift_headers(Some(source), LAST_MS, true);
    let same_day = gift_headers(Some(source), LAST_MS - 43_200_000, true);
    let after = gift_headers(Some(source), LAST_MS + 1, true);
    assert_eq!(before.announce, same_day.announce);
    assert_eq!(after.title, "BezVPN");
    assert!(plain(&after.announce).starts_with("Hello\n"));
    assert_ne!(
        plain(&before.announce).lines().nth(1),
        plain(&after.announce).lines().nth(1)
    );
    assert!(!plain(&after.board.unwrap()).contains("festive_until_ms"));

    let only_theme = r#"{"festive_through":"2026-12-31"}"#;
    assert_eq!(
        gift_headers(Some(only_theme), LAST_MS + 1, true).announce,
        EXISTING
    );
}

#[test]
fn oversized_and_control_character_copy_is_not_sent() {
    let source = json!({
        "name":"я".repeat(81), "hints":["line\nline"], "signature":"line\u{7f}"
    })
    .to_string();
    assert!(gift_headers(Some(&source), LAST_MS, true).board.is_none());
}

#[test]
fn gift_draws_remain_stable_for_the_account_until_moscow_midnight() {
    assert_eq!(draws(42, LAST_MS), draws(42, LAST_MS - 43_200_000));
    assert_ne!(draws(42, LAST_MS), draws(42, LAST_MS + 1));
    assert_ne!(draws(42, LAST_MS), draws(43, LAST_MS));
}

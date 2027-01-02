//! Calendar selection and rendering for Happ's ordinary announce header.

use super::server_data::Greetings;
use base64::{engine::general_purpose::STANDARD, Engine};
use chrono::{DateTime, Datelike, FixedOffset, NaiveDate};

fn moscow_date(unix_ms: i64) -> Option<NaiveDate> {
    // Recurring greetings use present-day Moscow civil time (UTC+03:00).
    let moscow = FixedOffset::east_opt(3 * 3600)?;
    Some(
        DateTime::from_timestamp_millis(unix_ms)?
            .with_timezone(&moscow)
            .date_naive(),
    )
}

fn holiday_kind(date: NaiveDate) -> Option<&'static str> {
    Some(match (date.month(), date.day()) {
        (12, 31) => "holiday-new-year-eve",
        (1, 1) => "holiday-new-year-day",
        (1, 7) => "holiday-christmas", // Christmas wins within the January break.
        (1, 2..=8) => "holiday-january-break",
        (1, 14) => "holiday-old-new-year",
        (2, 14) => "holiday-valentines",
        (2, 23) => "holiday-february-23",
        (3, 8) => "holiday-march-8",
        (4, 1) => "holiday-april-fools",
        (4, 12) => "holiday-cosmonautics",
        (5, 1) => "holiday-may-1",
        (5, 9) => "holiday-may-9",
        (6, 12) => "holiday-june-12",
        (9, 1) => "holiday-september-1",
        (11, 4) => "holiday-november-4",
        _ if date.ordinal() == 256 => "holiday-programmer",
        _ => return None,
    })
}

pub(super) enum AnnounceName<'a> {
    Account(&'a str),
    Gift(&'a str),
}

pub(super) fn announce(
    g: &Greetings,
    login: &str,
    name: AnnounceName<'_>,
    unix_ms: i64,
    day: usize,
    hour: i32,
    [theme, shared, special, line]: [f64; 4],
) -> String {
    let ordinary_kind = || match day {
        _ if (login.eq_ignore_ascii_case("oleg") && theme < 0.7) || shared < 0.12 => "oleg",
        1 if special < 0.4 => "monday",
        5 if special < 0.4 => "friday",
        0 | 6 if special < 0.6 => "weekend",
        0 | 6 => "general",
        _ => match hour {
            7..=11 => "morning",
            12..=16 => "day",
            17..=21 => "evening",
            _ => "night",
        },
    };
    let text = moscow_date(unix_ms)
        .and_then(holiday_kind)
        .and_then(|kind| g.pools.get(kind))
        .filter(|pool| !pool.is_empty())
        .or_else(|| g.pools.get(ordinary_kind()))
        .or_else(|| g.pools.get("general"))
        .and_then(|v| {
            if matches!(&name, AnnounceName::Gift(_)) {
                let named: Vec<_> = v.iter().filter(|text| text.contains("{name}")).collect();
                named.get((line * named.len() as f64) as usize).copied()
            } else {
                v.get((line * v.len() as f64) as usize)
            }
        })
        .map(String::as_str)
        .unwrap_or("{name}");
    let name = match name {
        AnnounceName::Account(name) => g.names.get(login).map(String::as_str).unwrap_or(name),
        AnnounceName::Gift(name) => name,
    };
    let weekday = [
        "воскресенье",
        "понедельник",
        "вторник",
        "среду",
        "четверг",
        "пятницу",
        "субботу",
    ][day];
    format!(
        "base64:{}",
        STANDARD.encode(text.replace("{name}", name).replace("{weekday}", weekday))
    )
}

#[cfg(test)]
mod tests {
    use super::super::server_data;
    use super::*;

    fn date(year: i32, month: u32, day: u32) -> NaiveDate {
        NaiveDate::from_ymd_opt(year, month, day).unwrap()
    }

    fn instant(utc: &str) -> i64 {
        DateTime::parse_from_rfc3339(utc)
            .unwrap()
            .timestamp_millis()
    }

    #[test]
    fn new_year_turns_at_moscow_midnight() {
        for (utc, expected) in [
            ("2026-12-30T20:59:59.999Z", None),
            ("2026-12-30T21:00:00Z", Some("holiday-new-year-eve")),
            ("2026-12-31T20:59:59.999Z", Some("holiday-new-year-eve")),
            ("2026-12-31T21:00:00Z", Some("holiday-new-year-day")),
            ("2027-01-01T20:59:59.999Z", Some("holiday-new-year-day")),
            ("2027-01-01T21:00:00Z", Some("holiday-january-break")),
        ] {
            assert_eq!(
                moscow_date(instant(utc)).and_then(holiday_kind),
                expected,
                "{utc}"
            );
        }
    }

    #[test]
    fn january_break_includes_both_ends_but_christmas_wins_on_the_seventh() {
        for (day, expected) in [
            (2, Some("holiday-january-break")),
            (6, Some("holiday-january-break")),
            (7, Some("holiday-christmas")),
            (8, Some("holiday-january-break")),
            (9, None),
            (13, None),
            (14, Some("holiday-old-new-year")),
            (15, None),
        ] {
            assert_eq!(holiday_kind(date(2027, 1, day)), expected, "January {day}");
        }
    }

    #[test]
    fn programmers_day_is_the_256th_day_in_leap_and_common_years() {
        for (year, day) in [(2024, 12), (2026, 13)] {
            assert_eq!(holiday_kind(date(year, 9, day - 1)), None);
            assert_eq!(holiday_kind(date(year, 9, day)), Some("holiday-programmer"));
            assert_eq!(holiday_kind(date(year, 9, day + 1)), None);
        }
    }

    #[test]
    fn calendar_pools_have_the_requested_sizes_and_valid_templates() {
        let greetings = server_data::greetings(&serde_json::Value::Null).unwrap();
        let mut dates = std::collections::BTreeMap::new();
        for day in 1..=365 {
            let date = NaiveDate::from_yo_opt(2026, day).unwrap();
            if let Some(kind) = holiday_kind(date) {
                dates.entry(kind).or_insert(date);
            }
        }
        let fixed_days = [
            (2, 14, "holiday-valentines"),
            (2, 23, "holiday-february-23"),
            (3, 8, "holiday-march-8"),
            (4, 1, "holiday-april-fools"),
            (4, 12, "holiday-cosmonautics"),
            (5, 1, "holiday-may-1"),
            (5, 9, "holiday-may-9"),
            (6, 12, "holiday-june-12"),
            (9, 1, "holiday-september-1"),
            (11, 4, "holiday-november-4"),
        ];
        for (month, day, kind) in fixed_days {
            assert_eq!(dates[kind], date(2026, month, day));
        }
        let mut configured = greetings
            .pools
            .keys()
            .filter(|kind| kind.starts_with("holiday-"));
        assert_eq!(dates.len(), 16);
        assert!(configured.all(|kind| dates.contains_key(kind.as_str())));
        let mut unique = std::collections::HashSet::new();
        for kind in dates.keys() {
            let lines = &greetings.pools[*kind];
            if matches!(*kind, "holiday-new-year-eve" | "holiday-new-year-day") {
                assert_eq!(lines.len(), 40, "{kind}");
            } else {
                assert!((15..=25).contains(&lines.len()), "{kind}");
            }
            for line in lines {
                assert!(unique.insert(line), "duplicate: {line}");
                assert!(line.contains("{name}"), "{line}");
                assert!(!line.contains(['\n', '\r']), "{line}");
                assert!(line.encode_utf16().count() <= 200, "{line}");
                assert!(
                    line.chars().any(|c| matches!(c, 'А'..='я' | 'ё' | 'Ё')),
                    "{line}"
                );
            }
        }
    }

    #[test]
    fn happ_header_prioritizes_holidays_and_keeps_the_ordinary_rotation() {
        let greetings = server_data::greetings(&serde_json::json!({
            "announceNameOverrides": {"oleg": "Олег"}
        }))
        .unwrap();
        for (utc, weekday, hour, draws, kind) in [
            (
                "2026-12-31T20:59:59.999Z",
                4,
                23,
                [0.0; 4],
                "holiday-new-year-eve",
            ),
            (
                "2026-12-31T21:00:00Z",
                5,
                0,
                [0.0; 4],
                "holiday-new-year-day",
            ),
            ("2027-01-08T21:00:00Z", 6, 0, [0.5, 0.5, 0.2, 0.0], "oleg"),
            (
                "2027-01-08T21:00:00Z",
                6,
                0,
                [0.9, 0.5, 0.2, 0.0],
                "weekend",
            ),
            ("2027-01-10T21:00:00Z", 1, 0, [0.9, 0.5, 0.2, 0.0], "monday"),
            ("2027-01-11T21:00:00Z", 2, 0, [0.9, 0.5, 0.2, 0.0], "night"),
        ] {
            let header = announce(
                &greetings,
                "oleg",
                AnnounceName::Account("Ignored"),
                instant(utc),
                weekday,
                hour,
                draws,
            );
            let text = STANDARD
                .decode(header.strip_prefix("base64:").unwrap())
                .unwrap();
            let weekday = [
                "",
                "понедельник",
                "вторник",
                "",
                "четверг",
                "пятницу",
                "субботу",
            ][weekday];
            let expected = greetings.pools[kind][0]
                .replace("{name}", "Олег")
                .replace("{weekday}", weekday);
            assert_eq!(String::from_utf8(text).unwrap(), expected, "{utc}: {kind}");
        }
    }

    #[test]
    fn gift_name_uses_the_named_members_of_the_existing_pool() {
        let greetings = Greetings {
            names: [("fixture".to_owned(), "Override".to_owned())]
                .into_iter()
                .collect(),
            pools: [(
                "monday".to_owned(),
                vec!["Ordinary".to_owned(), "{name}: {weekday}".to_owned()],
            )]
            .into_iter()
            .collect(),
        };
        let decode = |name| {
            let header = announce(
                &greetings,
                "fixture",
                name,
                instant("2027-01-11T10:00:00Z"),
                1,
                13,
                [0.9, 0.5, 0.2, 0.0],
            );
            String::from_utf8(
                STANDARD
                    .decode(header.strip_prefix("base64:").unwrap())
                    .unwrap(),
            )
            .unwrap()
        };
        assert_eq!(decode(AnnounceName::Account("Account")), "Ordinary");
        assert_eq!(decode(AnnounceName::Gift("Gift")), "Gift: понедельник");
    }
}

//! Who still runs an old BezVPN. Only devices whose owner agreed to send their
//! state are listed; everyone else is one number.

use super::{Store, UNAVAILABLE};
use axum::{
    extract::State,
    http::{header, StatusCode},
    response::{Html, IntoResponse, Response},
    routing::get,
    Router,
};
use bez_panel_server::presentation::{admin_page, html_text};

/// A device that was silent for longer says nothing about today.
const RECENT_DAYS: i32 = 30;

pub(super) fn routes() -> Router<Store> {
    Router::new().route("/admin/devices", get(show))
}

#[derive(Clone, Debug, PartialEq)]
struct Device {
    account_id: i64,
    person: String,
    platform: String,
    arch: Option<String>,
    version: String,
    seen: String,
    problem: Option<String>,
}

type Row = (
    i64,
    String,
    String,
    Option<String>,
    String,
    String,
    Option<String>,
);

fn device((account_id, person, platform, arch, version, seen, problem): Row) -> Device {
    Device {
        account_id,
        person,
        platform,
        arch,
        version,
        seen,
        problem,
    }
}

async fn show(State(store): State<Store>) -> Result<Response, StatusCode> {
    let latest = std::env::var("BEZ_CLIENT_VERSION").map_err(|_| UNAVAILABLE)?;
    let devices = sqlx::query_as::<_, Row>(
        "SELECT a.id AS account_id, a.display_name AS person, d.state->>'platform' AS platform,
                d.state->>'arch' AS arch, d.state->>'version' AS version,
                to_char(d.last_seen AT TIME ZONE 'Europe/Moscow','DD.MM.YYYY HH24:MI') AS seen,
                d.state->'lastError'->>'code' AS problem
         FROM bez_device_status d JOIN accounts a ON a.id=d.account_id
         WHERE a.enabled AND d.last_seen > now() - make_interval(days => $1)
         ORDER BY d.last_seen DESC, a.id, d.installation",
    )
    .bind(RECENT_DAYS)
    .fetch_all(&store.db)
    .await
    .map_err(|_| UNAVAILABLE)?
    .into_iter()
    .map(device)
    .collect::<Vec<_>>();
    let unknown = sqlx::query_scalar::<_, i64>(
        "SELECT count(*) FROM accounts a WHERE a.enabled AND a.role='user' AND NOT EXISTS (
           SELECT 1 FROM bez_device_status d
           WHERE d.account_id=a.id AND d.last_seen > now() - make_interval(days => $1))",
    )
    .bind(RECENT_DAYS)
    .fetch_one(&store.db)
    .await
    .map_err(|_| UNAVAILABLE)?;
    Ok((
        [(header::CACHE_CONTROL, "no-store")],
        Html(admin_page(
            "Версии BezVPN",
            "/admin/devices",
            &body(&latest, &devices, unknown),
        )),
    )
        .into_response())
}

fn numbers(version: &str) -> Vec<u64> {
    let mut parts = version
        .split('.')
        .map(|part| part.parse().unwrap_or(0))
        .collect::<Vec<_>>();
    while parts.last() == Some(&0) {
        parts.pop();
    }
    parts
}

fn behind(version: &str, latest: &str) -> bool {
    numbers(version) < numbers(latest)
}

fn system(device: &Device) -> String {
    let platform = match device.platform.as_str() {
        "macos" => "macOS",
        "windows" => "Windows",
        "linux" => "Linux",
        other => other,
    };
    match device.arch.as_deref() {
        Some("arm64") => format!("{platform} ARM64"),
        Some(arch) => format!("{platform} {arch}"),
        None => platform.into(),
    }
}

/// The client names a failure only by these codes.
fn problem(code: Option<&str>) -> &str {
    match code {
        None => "",
        Some("no-internet") => "не было интернета",
        Some("no-exit") => "серверы VPN не отвечали",
        Some("chosen-exit") => "выбранный сервер не отвечал",
        Some("path") => "сайты через этот режим не открывались",
        Some("engine") => "служба VPN не запустилась",
        Some("mode-failed") => "режим не включился",
        Some(_) => "неизвестная ошибка",
    }
}

fn row(device: &Device, latest: &str) -> String {
    let (class, note) = if behind(&device.version, latest) {
        ("tag tag-warning", "отстаёт")
    } else {
        ("tag tag-success", "обновлён")
    };
    format!(
        "<tr><td><a href=\"/admin/users/{}\">{}</a></td><td>{}</td><td>{} <span class=\"{class}\">{note}</span></td><td>{}</td><td>{}</td></tr>",
        device.account_id,
        html_text(&device.person),
        html_text(&system(device)),
        html_text(&device.version),
        html_text(&device.seen),
        problem(device.problem.as_deref()),
    )
}

fn body(latest: &str, devices: &[Device], unknown: i64) -> String {
    let (old, current): (Vec<_>, Vec<_>) = devices
        .iter()
        .partition(|device| behind(&device.version, latest));
    let table = if devices.is_empty() {
        "<p class=\"muted\">Пока никто не разрешил отправлять состояние.</p>".into()
    } else {
        format!(
            "<div class=\"card\" style=\"overflow-x:auto\"><table style=\"width:100%;text-align:left\"><thead><tr><th>Кто</th><th>Система</th><th>Версия</th><th>Последняя связь, МСК</th><th>Последняя ошибка</th></tr></thead><tbody>{}</tbody></table></div>",
            old.iter()
                .chain(&current)
                .map(|device| row(device, latest))
                .collect::<String>()
        )
    };
    format!(
        "<h1>Версии BezVPN</h1>
<p>Сейчас раздаётся {}.</p>
<ul><li>Отстают: {}</li><li>Обновлены: {}</li><li>Неизвестно: {unknown}</li></ul>
<p class=\"muted\">«Неизвестно» — люди, у которых клиент за {RECENT_DAYS} дней ничего не прислал: они не разрешили отправлять состояние, пользуются телефоном или не включали BezVPN.</p>
{table}",
        html_text(latest),
        old.len(),
        current.len(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn of(person: &str, version: &str) -> Device {
        Device {
            account_id: 7,
            person: person.into(),
            platform: "macos".into(),
            arch: Some("arm64".into()),
            version: version.into(),
            seen: "24.12.2026 20:00".into(),
            problem: Some("no-exit".into()),
        }
    }

    /// 1.10 is newer than 1.9: a comparison of text would call it older.
    #[test]
    fn versions_compare_as_numbers() {
        assert!(behind("1.4.4", "1.5.0"));
        assert!(behind("1.9.0", "1.10"));
        assert!(!behind("1.10", "1.9.9"));
        assert!(!behind("1.5", "1.5.0"));
        assert!(!behind("1.5.1", "1.5.0"));
    }

    #[test]
    fn devices_that_lag_come_first_and_the_silent_ones_are_counted() {
        let html = body("1.5.0", &[of("Новый", "1.5.0"), of("Старый", "1.4.4")], 3);
        assert!(html.find("Старый").unwrap() < html.find("Новый").unwrap());
        for text in ["Отстают: 1", "Обновлены: 1", "Неизвестно: 3", "macOS ARM64"]
        {
            assert!(html.contains(text), "{text}");
        }
    }

    /// A name comes from a form and must not become markup.
    #[test]
    fn names_are_escaped() {
        let html = body("1.5.0", &[of("<script>", "1.4.4")], 0);
        assert!(!html.contains("<script>") && html.contains("&lt;script&gt;"));
    }
}

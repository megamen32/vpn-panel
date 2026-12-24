use crate::{
    presentation_admin::admin_layout,
    presentation_shell::{html_text, page},
};
use serde_json::Value;
use std::net::IpAddr;

fn date(ms: i64) -> String {
    chrono::DateTime::from_timestamp_millis(ms)
        .map(|t| t.format("%Y-%m-%d %H:%M UTC").to_string())
        .unwrap_or_default()
}
fn row(v: &Value, now: i64, default_window: i64) -> Option<String> {
    let ip = v["ip"].as_str()?.parse::<IpAddr>().ok()?;
    let source = html_text(v["source"].as_str().unwrap_or(""));
    let idle = v["permanent"] == true;
    let window = v["inactivityMs"]
        .as_i64()
        .filter(|v| *v != 0)
        .unwrap_or(default_window);
    let until = if idle {
        v["expiresAt"]
            .as_i64()
            .or_else(|| v["lastSeen"].as_i64()?.checked_add(window))
    } else {
        v["until"].as_i64()
    };
    let expiry = if idle && window < 0 {
        "Без срока".into()
    } else {
        until.map_or_else(
            || "—".into(),
            |t| {
                format!(
                    "{} · {} мин.",
                    date(t),
                    t.saturating_sub(now).max(0) / 60000
                )
            },
        )
    };
    let kind = if idle {
        "По неактивности"
    } else {
        "TTL"
    };
    let seen = v["lastSeen"].as_i64().map(date).unwrap_or_default();
    Some(format!(
        r#"<tr><td>{ip}</td><td>{source}</td><td>{kind}</td><td>{seen}</td><td>{expiry}</td><td><form method="post" action="/api/admin/smart-dns/allowlist/remove"><input type="hidden" name="ip" value="{ip}"><button class="btn btn-danger">Удалить</button></form></td></tr>"#
    ))
}
pub fn render(snapshot: Option<&Value>, detected: Option<IpAddr>, message: &str) -> String {
    let data = snapshot.unwrap_or(&Value::Null);
    let now = data["now"].as_i64().unwrap_or_default();
    let entries = data["allowed"].as_array().map_or(&[][..], Vec::as_slice);
    let window = entries
        .iter()
        .find_map(|v| v["inactivityMs"].as_i64().filter(|w| *w != 0))
        .unwrap_or(30 * 86400000);
    let rows = entries
        .iter()
        .filter_map(|v| row(v, now, window))
        .collect::<String>();
    let ip = detected.map(|v| v.to_string()).unwrap_or_default();
    let message = html_text(message);
    let body = format!(
        r#"<h1>Smart DNS · разрешённые адреса</h1><p>{message}</p><section class="card"><p>Ваш адрес: {ip}. Для обычного DNS укажите внешний IP сети. Записи с пометкой «По неактивности» продлеваются при обращении к DNS.</p>
    <form method="post" action="/api/admin/smart-dns/allowlist/add"><input name="ip" required placeholder="IPv4 / IPv6" value="{ip}"><select name="source"><option value="panel:manual">Вручную · по неактивности</option><option value="auto">На заданный срок</option><option value="panel">Панель · по неактивности</option></select><label>Срок в часах <input type="number" name="ttlHours" value="24" min="0.01" step="any"></label><button class="btn btn-primary">Добавить</button></form></section>
    <section class="card"><table><thead><tr><th>IP</th><th>Источник</th><th>Срок</th><th>Последний запрос</th><th>Удаление</th><th></th></tr></thead><tbody>{rows}</tbody></table></section>"#
    );
    page("Smart DNS", &admin_layout("/admin/smart-dns", &body))
}

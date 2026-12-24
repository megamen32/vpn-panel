use super::*;
use serde_json::{json, Value};
use std::{collections::HashSet, time::Duration};
const GROUPS: [(&str, &str); 4] = [
    ("US", "США"),
    ("DE", "Германия"),
    ("FI", "Финляндия"),
    ("WORLD", "Мир"),
];
fn date(t: f64) -> Option<String> {
    let local = chrono::DateTime::from_timestamp(t.floor() as i64, 0)?
        .checked_add_signed(chrono::Duration::hours(3))?;
    Some(local.format("%d.%m.%Y, %H:%M:%S").to_string())
}
fn title<'a>(candidate: &'a Value, default: &'a str) -> String {
    let code = candidate["country"].as_str().unwrap_or(default);
    let label = GROUPS
        .iter()
        .find(|(id, _)| *id == code)
        .map_or(code, |(_, name)| *name);
    format!(
        "{label} · {}",
        if candidate["type"] == "vps" {
            "VPS"
        } else {
            "Proxy5"
        }
    )
}
fn latency(c: &Value, missing: &str) -> String {
    c["latency_ms"]
        .as_f64()
        .map_or_else(|| missing.into(), |n| format!("{} мс", n.round()))
}
fn percentage(c: &Value) -> String {
    format!(
        "{}%",
        (c["stability"].as_f64().unwrap_or_default() * 100.).round()
    )
}
fn group(id: &str, label: &str, g: &Value, now: f64) -> Option<Value> {
    let ready = g["ready"].as_bool()?;
    let selected = g.get("selected")?;
    let mut candidates = g["candidates"].as_array()?.iter().collect::<Vec<_>>();
    if candidates.len() > 1000 {
        return None;
    }
    let mut ids = HashSet::new();
    for c in &candidates {
        if !ids.insert(c["id"].as_str()?)
            || !matches!(c["type"].as_str()?, "vps" | "proxy5")
            || !c["eligible"].is_boolean()
            || !(0.0..=1.).contains(&c["stability"].as_f64()?)
        {
            return None;
        }
        if !c.get("country")?.is_null() {
            let cc = c["country"].as_str()?;
            if cc.len() != 2 || !cc.bytes().all(|b| b.is_ascii_uppercase()) {
                return None;
            }
        }
        for key in ["latency_ms", "last_success"] {
            if !c.get(key)?.is_null() && c[key].as_f64()? < 0. {
                return None;
            }
        }
    }
    let active = candidates
        .iter()
        .copied()
        .find(|c| c["id"] == *selected && c["eligible"] == true);
    if active.is_none() && (ready || !selected.is_null()) {
        return None;
    }
    let vps = candidates.iter().filter(|c| c["type"] == "vps").count();
    let available = candidates.iter().filter(|c| c["eligible"] == true).count();
    let score = |c: &Value| {
        c["latency_ms"].as_f64().unwrap_or(f64::INFINITY)
            + 500. * (1. - c["stability"].as_f64().unwrap_or_default())
    };
    candidates.sort_by(|a, b| {
        (b["eligible"] == true)
            .cmp(&(a["eligible"] == true))
            .then_with(|| score(a).total_cmp(&score(b)))
    });
    let best = candidates
        .iter()
        .take(3)
        .map(|c| {
            let check = match c["last_success"].as_f64() {
                None => "время проверки неизвестно".to_owned(),
                Some(t) if t > now => "время проверки из будущего".into(),
                Some(t) => format!("проверено {}", date(t).unwrap_or_default()),
            };
            format!(
                "{} · {} · успех {} · {check}{}",
                title(c, "Страна не проверена"),
                latency(c, "без замера"),
                percentage(c),
                if c["eligible"] == true {
                    ""
                } else {
                    " · не готов"
                }
            )
        })
        .collect::<Vec<_>>()
        .join("; ");
    let count = format!(
        "Кандидаты: VPS {vps}, Proxy5 {} (готовых {available})",
        candidates.len() - vps
    );
    Some(
        json!({"id":id,"label":label,"state":if ready{"Маршрут готов"}else{"Нет доступного маршрута"},"selected":active.map_or_else(||"Нет доступного маршрута".into(),|c|title(c,label)),"latency":active.map_or_else(||"—".into(),|c|latency(c,"Нет замера задержки")),"stability":active.map_or_else(||"Нет успешных проверок".into(),|c|format!("Успешность/стабильность {}",percentage(c))),"candidates":if best.is_empty(){count}else{format!("{count}; лучшие: {best}")}}),
    )
}
fn display(v: &Value, now: f64) -> Option<Value> {
    if v["schemaVersion"] != 1
        || v["mode"] != "geo-auto"
        || v.get("stale").is_some_and(|s| !s.is_boolean())
        || !(v["updatedAt"].is_null() || v["updatedAt"].is_number())
    {
        return None;
    }
    let groups = GROUPS
        .map(|(id, label)| group(id, label, &v["groups"][id], now))
        .into_iter()
        .collect::<Option<Vec<_>>>()?;
    let freshness = match v["updatedAt"].as_f64() {
        Some(t) if t > now => format!(
            "Данные устарели; время обновления из будущего: {}",
            date(t)?
        ),
        Some(t) if v["stale"] == true => {
            format!("Данные устарели; последнее обновление {}", date(t)?)
        }
        Some(t) if v["stale"] == false => format!("Обновлено {}", date(t)?),
        None if v["stale"] == true => "Данные устарели; время обновления не указано".into(),
        _ => "Свежесть не подтверждена; время обновления не указано".into(),
    };
    Some(json!({"freshness":freshness,"groups":groups}))
}
pub(super) async fn snapshot() -> Value {
    let data = gateway::request(
        axum::http::Uri::from_static("http://127.0.0.1:21181/status"),
        axum::http::Method::GET,
        None,
        None,
        Duration::from_millis(1500),
    )
    .await;
    let now = std::time::UNIX_EPOCH
        .elapsed()
        .unwrap_or_default()
        .as_secs_f64();
    data.as_ref().ok().and_then(|v|display(v,now)).unwrap_or_else(||{
        let reason=match data{Ok(_)=>"вернула данные неверного формата",Err(StatusCode::GATEWAY_TIMEOUT)=>"не ответила за 1,5 с",_=>"не отвечает"};
        json!({"freshness":format!("Служба авто-маршрутов недоступна: {reason}."),"groups":GROUPS.map(|(id,label)|json!({"id":id,"label":label,"state":"Нет данных","selected":"Нет данных","latency":"—","stability":"—","candidates":"Кандидаты: нет данных"}))})
    })
}
pub(super) async fn read() -> Response {
    (
        [(header::CACHE_CONTROL, "no-store")],
        Json(snapshot().await),
    )
        .into_response()
}

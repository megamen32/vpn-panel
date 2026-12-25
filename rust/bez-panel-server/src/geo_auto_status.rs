//! Strict redacted GeoAuto status projection; no IO or candidate identifier leaks.
use serde_json::{json, Value};
use std::collections::BTreeSet;
const GROUPS: [(&str, &str); 4] = [
    ("US", "США"),
    ("DE", "Германия"),
    ("FI", "Финляндия"),
    ("WORLD", "Мир"),
];
#[derive(Clone, Copy, PartialEq, Eq)]
enum Transport {
    Vps,
    Proxy5,
}
impl Transport {
    fn label(self) -> &'static str {
        match self {
            Self::Vps => "VPS",
            Self::Proxy5 => "Proxy5",
        }
    }
}
struct Candidate {
    country: Option<String>,
    transport: Transport,
    eligible: bool,
    latency: Option<f64>,
    stability: f64,
    last_success: Option<f64>,
}
struct Group {
    ready: bool,
    selected: Option<usize>,
    candidates: Vec<Candidate>,
}
pub struct Snapshot {
    updated: Option<f64>,
    stale: Option<bool>,
    groups: Vec<Group>,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Failure {
    Timeout,
    Unreachable,
    Http(Option<u16>),
    InvalidResponse,
}
fn finite(v: &Value) -> Option<f64> {
    v.as_f64().filter(|v| v.is_finite())
}
fn optional_num(v: &Value, min: Option<f64>) -> Option<Option<f64>> {
    if v.is_null() {
        Some(None)
    } else {
        finite(v).filter(|n| min.is_none_or(|m| *n >= m)).map(Some)
    }
}
fn candidate(v: &Value) -> Option<(&str, Candidate)> {
    let id = v.get("id")?.as_str()?;
    let country = match v.get("country")? {
        Value::Null => None,
        x => Some(
            x.as_str()
                .filter(|s| s.len() == 2 && s.bytes().all(|b| b.is_ascii_uppercase()))?
                .to_owned(),
        ),
    };
    let transport = match v.get("type")?.as_str()? {
        "vps" => Transport::Vps,
        "proxy5" => Transport::Proxy5,
        _ => return None,
    };
    Some((
        id,
        Candidate {
            country,
            transport,
            eligible: v.get("eligible")?.as_bool()?,
            latency: optional_num(v.get("latency_ms")?, Some(0.0))?,
            stability: finite(v.get("stability")?).filter(|n| (0.0..=1.0).contains(n))?,
            last_success: optional_num(v.get("last_success")?, Some(0.0))?,
        },
    ))
}
fn group(v: &Value) -> Option<Group> {
    let ready = v.get("ready")?.as_bool()?;
    let selected = match v.get("selected")? {
        Value::Null => None,
        x => Some(x.as_str()?),
    };
    let source = v.get("candidates")?.as_array()?;
    if source.len() > 1000 {
        return None;
    };
    let mut seen = BTreeSet::new();
    let mut chosen = None;
    let mut candidates = Vec::new();
    for (i, x) in source.iter().enumerate() {
        let (id, c) = candidate(x)?;
        if !seen.insert(id) {
            return None;
        }
        if selected == Some(id) {
            if !c.eligible {
                return None;
            }
            chosen = Some(i)
        }
        candidates.push(c)
    }
    if (ready || selected.is_some()) && chosen.is_none() {
        return None;
    }
    Some(Group {
        ready,
        selected: chosen,
        candidates,
    })
}
pub fn parse(v: &Value) -> Option<Snapshot> {
    if finite(v.get("schemaVersion")?) != Some(1.0) || v.get("mode")?.as_str() != Some("geo-auto") {
        return None;
    };
    let groups = v.get("groups")?.as_object()?;
    let stale = match v.get("stale") {
        None => None,
        Some(x) => Some(x.as_bool()?),
    };
    let updated = match v.get("updatedAt") {
        None | Some(Value::Null) => None,
        Some(x) => Some(finite(x)?),
    };
    Some(Snapshot {
        updated,
        stale,
        groups: GROUPS
            .iter()
            .map(|(id, _)| group(groups.get(*id)?))
            .collect::<Option<Vec<_>>>()?,
    })
}
fn country<'a>(c: Option<&'a str>, fallback: &'a str) -> &'a str {
    match c {
        Some("US") => "США",
        Some("DE") => "Германия",
        Some("FI") => "Финляндия",
        Some(x) => x,
        None => fallback,
    }
}
fn rounded(n: f64) -> String {
    let n = n.round();
    if n == 0.0 {
        return "0".into();
    }
    if n >= 1e21 {
        let s = format!("{n:e}");
        let (m, e) = s.split_once('e').unwrap();
        format!("{m}e+{e}")
    } else {
        format!("{n:.0}")
    }
}
fn latency(c: &Candidate, missing: &str) -> String {
    c.latency
        .map(|x| format!("{} мс", rounded(x)))
        .unwrap_or_else(|| missing.into())
}
fn penalty(c: &Candidate) -> f64 {
    c.latency.unwrap_or(f64::INFINITY) + 500.0 * (1.0 - c.stability)
}
pub fn display(
    snapshot: Result<&Snapshot, Failure>,
    now_secs: f64,
    moscow: impl Fn(f64) -> String,
) -> Value {
    let Ok(s) = snapshot else {
        let reason = match snapshot.err().unwrap() {
            Failure::Timeout => "не ответила за 1,5 с".into(),
            Failure::Unreachable => "не отвечает".into(),
            Failure::Http(Some(404)) => "пока не предоставляет статус (404)".into(),
            Failure::Http(Some(code)) => format!("вернула HTTP {code}"),
            Failure::Http(None) => "вернула HTTP ошибку".into(),
            Failure::InvalidResponse => "вернула данные неверного формата".into(),
        };
        return json!({"freshness":format!("Служба авто-маршрутов недоступна: {reason}."),"groups":GROUPS.iter().map(|(id,label)|json!({"id":id,"label":label,"state":"Нет данных","selected":"Нет данных","latency":"—","stability":"—","candidates":"Кандидаты: нет данных"})).collect::<Vec<_>>()});
    };
    let future = s.updated.is_some_and(|t| t > now_secs);
    let updated = s.updated.map(&moscow);
    let freshness = if s.stale == Some(true) || future {
        format!(
            "Данные устарели{}",
            if future {
                format!(
                    "; время обновления из будущего: {}",
                    updated.as_deref().unwrap_or("Invalid Date")
                )
            } else if let Some(t) = updated.as_deref().filter(|t| !t.is_empty()) {
                format!("; последнее обновление {t}")
            } else {
                "; время обновления не указано".into()
            }
        )
    } else if s.stale == Some(false) && updated.as_deref().is_some_and(|t| !t.is_empty()) {
        format!("Обновлено {}", updated.as_deref().unwrap())
    } else {
        "Свежесть не подтверждена; время обновления не указано".into()
    };
    let groups=GROUPS.iter().zip(&s.groups).map(|((id,label),g)|{let chosen=g.selected.map(|i|&g.candidates[i]);let vps=g.candidates.iter().filter(|c|c.transport==Transport::Vps).count();let eligible=g.candidates.iter().filter(|c|c.eligible).count();let mut top=g.candidates.iter().collect::<Vec<_>>();top.sort_by(|a,b|b.eligible.cmp(&a.eligible).then_with(||penalty(a).partial_cmp(&penalty(b)).unwrap_or(std::cmp::Ordering::Equal)));let top=top.into_iter().take(3).map(|c|format!("{} · {} · {} · успех {}%{}{}",country(c.country.as_deref(),"Страна не проверена"),c.transport.label(),latency(c,"без замера"),rounded(c.stability*100.0),match c.last_success{None=>" · время проверки неизвестно".into(),Some(t)if t>now_secs=>" · время проверки из будущего".into(),Some(t)=>format!(" · проверено {}",moscow(t))},if c.eligible{""}else{" · не готов"})).collect::<Vec<_>>();let summary=format!("Кандидаты: VPS {vps}, Proxy5 {} (готовых {eligible})",g.candidates.len()-vps);let summary=if top.is_empty(){summary}else{format!("{summary}; лучшие: {}",top.join("; "))};json!({"id":id,"label":label,"state":if g.ready&&chosen.is_some(){"Маршрут готов"}else{"Нет доступного маршрута"},"selected":chosen.map(|c|format!("{} · {}",country(c.country.as_deref(),label),c.transport.label())).unwrap_or_else(||"Нет доступного маршрута".into()),"latency":chosen.map(|c|latency(c,"Нет замера задержки")).unwrap_or_else(||"—".into()),"stability":chosen.map(|c|format!("Успешность/стабильность {}%",rounded(c.stability*100.0))).unwrap_or_else(||"Нет успешных проверок".into()),"candidates":summary})}).collect::<Vec<_>>();
    json!({"freshness":freshness,"groups":groups})
}

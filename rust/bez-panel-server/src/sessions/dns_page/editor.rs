use super::*;
use std::collections::HashMap;

fn select(field: &str, title: &str, value: &str, choices: &[(&str, &str)], locked: bool) -> String {
    let options = choices
        .iter()
        .map(|(key, label)| {
            format!(
                r#"<option value="{key}"{}>{label}</option>"#,
                if *key == value { " selected" } else { "" }
            )
        })
        .collect::<Vec<_>>()
        .concat();
    let unknown = if choices.iter().any(|(k, _)| *k == value) {
        String::new()
    } else {
        format!(r#"<option value="{0}" selected>{0}</option>"#, h(value))
    };
    let disabled = if locked { " disabled" } else { "" };
    format!(
        r#"<select class="input rule-select" data-field="{field}"{disabled} title="{title}">{options}{unknown}</select>"#
    )
}
fn conditions(values: &[Value], locked: bool, geo: bool) -> String {
    let chips=[("internalDns","Из локальной сети","запрос пришёл из локальной сети — снять значит «здесь правило не действует»"),("externalDns","Из внешней сети","запрос пришёл извне, через публичный Smart DNS — снять значит «здесь правило не действует»"),("vpn","При включённом VPN","у клиента включён профиль VPN — снять значит «здесь правило не действует»")].into_iter().map(|(key,label,hint)|{
 let on=if geo{key=="vpn"}else{values.iter().any(|v|v==key)};
 let checked=if on{" checked"}else{""};
 let disabled=if locked{" disabled"}else{""};
 format!(r#"<label class="chip" title="{hint}"><input type="checkbox" data-condition="{key}"{checked}{disabled}><span>{label}</span></label>"#)
 }).collect::<Vec<_>>().concat();
    format!(r#"<div class="rule-conds">{chips}</div>"#)
}
fn summary(text: &str, through: &[Value], conditions: &[Value]) -> String {
    fn name(v: &Value) -> &str {
        match s(v) {
            "vpn2" => "VPN 2",
            "vusa" => "VUSA",
            x => x,
        }
    }
    let route = match through {
        [] => "маршрут не задан".into(),
        [v, ..] if v == "direct" => "напрямую, без туннеля".into(),
        [v] => format!("через {}", name(v)),
        [a, b, ..] => format!("сначала {}, при сбое {}", name(a), name(b)),
    };
    let scope = match conditions.len() {
        0 => "не применяется ни при каких условиях".into(),
        3.. => "применяется всегда".into(),
        _ => format!(
            "только {}",
            conditions
                .iter()
                .map(|v| match s(v) {
                    "internalDns" => "в локальной сети",
                    "externalDns" => "во внешней сети",
                    _ => "при включённом VPN",
                })
                .collect::<Vec<_>>()
                .join(" и ")
        ),
    };
    h(&format!("{text} → {route}, {scope}"))
}

fn row(r: &Value, number: usize, protected: bool, duplicate: bool) -> String {
    let text = s(&r["text"]);
    let geo = r["match"] == "set" || text.starts_with("geoip:") || text.starts_with("geosite:");
    let locked = geo || protected;
    let through = list(&r["through"]);
    let scope = list(&r["conditions"]);
    let route = join(through.iter().map(e), ",");
    let mut sorted = scope.iter().map(s).collect::<Vec<_>>();
    sorted.sort();
    let original = json!({"text":text,"match":r["match"],"through":through,"conditions":sorted});
    let choices = [
        ("direct", "Прямой"),
        ("vpn2", "VPN 2"),
        ("vusa", "VUSA"),
        ("vpn2,vusa", "VPN 2 → VUSA"),
        ("vusa,vpn2", "VUSA → VPN 2"),
    ];
    let badges=[(geo,r#"<span class="tag tag-info rule-badge" title="Готовый список IP или сайтов: работает только с VPN">geo-набор</span>"#),(protected,include_str!("protected.html")),(duplicate,r#"<span class="tag tag-neutral rule-badge" title="На этот домен есть другое правило с другими условиями — сработает самое специфичное">дубль домена</span>"#)].into_iter().filter_map(|(show,html)|show.then_some(html)).collect::<String>();
    format!(
        include_str!("rule.html"),
        locked = if locked { " is-locked" } else { "" },
        id = e(&r["id"]),
        text = h(text),
        route = route,
        conditions = join(scope.iter().map(e), ","),
        flag = u8::from(locked),
        original = h(&original.to_string()),
        number = number,
        readonly = if locked { " readonly" } else { "" },
        matches = select(
            "match",
            "Как сопоставлять домен",
            s(&r["match"]),
            &[("exact", "Точное"), ("suffix", "Суффикс"), ("set", "Набор")],
            locked
        ),
        routes = select(
            "through",
            "Куда направляется DNS-запрос: напрямую или через туннель",
            &route,
            &choices[usize::from(geo)..],
            locked
        ),
        chips = conditions(scope, locked, geo),
        remove = if protected {
            ""
        } else {
            include_str!("remove.html")
        },
        summary = summary(text, through, scope),
        badges = badges
    )
}
pub(super) fn render(rules: &[Value], revision: &str, cidrs: &Value) -> String {
    let protected: Value = serde_json::from_str(include_str!(
        "../../../../../deploy/smartdns/protected-policy.json"
    ))
    .expect("embedded protected policy");
    let pinned = |r: &Value| {
        s(&r["id"]).starts_with("protected:")
            || list(&protected["proxyOnlySuffixes"])
                .iter()
                .any(|v| r["text"] == *v || s(&r["text"]).ends_with(&format!(".{}", s(v))))
    };
    let n = rules.iter().filter(|r| pinned(r)).count();
    let mut counts = HashMap::new();
    for r in rules {
        *counts.entry(s(&r["text"])).or_insert(0) += 1;
    }
    let rows = rules
        .iter()
        .enumerate()
        .map(|(i, r)| row(r, i + 1, pinned(r), counts[s(&r["text"])] > 1))
        .collect::<String>();
    let summary = join(
        [("direct", "прямых"), ("vpn2", "VPN 2"), ("vusa", "VUSA")]
            .into_iter()
            .filter_map(|(key, label)| {
                let n = rules.iter().filter(|r| r["through"][0] == key).count();
                (n > 0).then(|| format!("{n} {label}"))
            }),
        " · ",
    );
    let blank = json!({"id":"","text":"","match":"suffix","through":["direct"],"conditions":["externalDns","internalDns","vpn"]});
    let system = list(cidrs)
        .iter()
        .map(|v| format!(include_str!("system.html"), cidr = e(v)))
        .collect::<Vec<_>>()
        .concat();
    format!(
        include_str!("editor.html"),
        count = rules.len(),
        summary = summary,
        locked = if n == 0 {
            String::new()
        } else {
            format!(", {n} из них закреплены политикой безопасности")
        },
        total = rules.len() + list(cidrs).len(),
        system = system,
        rows = rows,
        revision = h(revision),
        template = row(&blank, 1, false, false),
        cidrs = script(cidrs)
    ) + &format!(
        include_str!("quick.html"),
        revision = script(&json!(revision))
    )
}

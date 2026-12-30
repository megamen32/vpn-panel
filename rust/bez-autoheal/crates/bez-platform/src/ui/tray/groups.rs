//! One group of sites in the menu: its server and the choice of another one.
//! The main direction is a group like the others.
use super::compact::{label, node, DesktopTrayRoute, TrayChoice};
use super::{hints, DesktopMenuNode};
use serde_json::json;

const AUTO: &str = "auto";

fn action(id: String, title: &str, group: &str, value: &str, checked: bool) -> DesktopMenuNode {
    DesktopMenuNode {
        enabled: true,
        checked,
        payload: Some(json!({"action":"group-endpoint","group":group,"value":value})),
        ..node(&id, "action", label(title))
    }
}

fn pinned(route: &DesktopTrayRoute) -> Option<&str> {
    route.selected.as_deref().filter(|value| *value != AUTO)
}

pub(super) fn server_name(route: &DesktopTrayRoute, id: &str) -> String {
    match id {
        "direct" => return "напрямую".into(),
        "block" | "blocked" | "blackhole" => return "заблокировано".into(),
        _ => {}
    }
    let known = route.choices.iter().find(|choice| choice.id == id);
    let own = route.endpoint_label.as_ref();
    known
        .map(|choice| &choice.label)
        .or(own.filter(|_| route.endpoint.as_deref() == Some(id)))
        .filter(|name| !name.trim().is_empty())
        .cloned()
        .or_else(|| route.exit_country.clone())
        .unwrap_or_else(|| "сервер без названия".into())
}

fn name(route: &DesktopTrayRoute) -> String {
    match route.role.trim() {
        "Main" | "" => "Основная".into(),
        "AI" => "ИИ".into(),
        role => role.into(),
    }
}

/// The group and its server on one line. A choice of the person is shown at
/// once; an automatic one only after the engine confirmed it.
pub(super) fn title(route: &DesktopTrayRoute, blocked: bool) -> String {
    let server = match (pinned(route), route.endpoint.as_deref()) {
        _ if blocked => "закрыто, нет разрешённого сервера".into(),
        (Some(id), _) => format!("{} · вручную", server_name(route, id)),
        (None, _) if route.at_router => "через роутер".into(),
        (None, Some(id)) if route.verified => server_name(route, id),
        _ => "выбираю сервер".into(),
    };
    format!("{}: {server}", name(route))
}

fn measured(choice: &TrayChoice) -> String {
    match (choice.reachable, choice.latency_ms) {
        (Some(false), _) => " · не отвечает".into(),
        (_, Some(ms)) => format!(" · {ms:.0} мс"),
        _ => String::new(),
    }
}

/// Servers that answer fast come first, then the unmeasured, then the silent.
fn order(choice: &TrayChoice) -> (u8, u64) {
    match (choice.reachable, choice.latency_ms) {
        (Some(false), _) => (2, 0),
        (_, Some(ms)) => (0, ms as u64),
        _ => (1, 0),
    }
}

pub(super) fn menu(route: &DesktopTrayRoute, blocked: bool) -> DesktopMenuNode {
    let group = &route.group;
    let id = format!("group:{group}");
    let title = label(&title(route, blocked));
    if route.choices.is_empty() {
        return node(&id, "status", title);
    }
    let pin = pinned(route);
    let why = route
        .why
        .as_deref()
        .filter(|why| pin.is_none() && !why.trim().is_empty())
        .map(|why| node(&format!("{id}:why"), "status", label(why)));
    let mut servers = route.choices.iter().collect::<Vec<_>>();
    servers.sort_by_key(|choice| order(choice));
    let servers = servers.into_iter().map(|choice| {
        let now = pin.is_none() && route.verified && route.endpoint.as_ref() == Some(&choice.id);
        let text = format!(
            "{}{}{}",
            server_name(route, &choice.id),
            measured(choice),
            if now { " · сейчас" } else { "" }
        );
        let checked = pin == Some(choice.id.as_str());
        let row = action(
            format!("{id}:to:{}", choice.id),
            &text,
            group,
            &choice.id,
            checked,
        );
        hints::with(row, hints::SERVER)
    });
    let auto = action(format!("{id}:auto"), "Авто", group, AUTO, pin.is_none());
    let auto = hints::with(auto, hints::AUTO);
    let hint = match group.as_str() {
        "main" => hints::MAIN_GROUP,
        _ => hints::GROUP,
    };
    DesktopMenuNode {
        children: why
            .into_iter()
            .chain([auto, node(&format!("{id}:line"), "separator", "")])
            .chain(servers)
            .collect(),
        ..hints::with(node(&id, "submenu", title), hint)
    }
}

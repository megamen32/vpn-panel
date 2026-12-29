//! Pure, compact macOS presentation of the authenticated desktop snapshot.
//! Metrics are observations, never inferred from a selected endpoint or a mode.
use super::icon::{icon_plan, IconPlan, IconState};
use super::{DesktopMenuNode, DesktopTraySnapshot};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

const LIVE_TRAFFIC_MAX_AGE_SECONDS: u64 = 15;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DesktopTrayRoute {
    pub group: String,
    pub role: String,
    pub endpoint: Option<String>,
    #[serde(default)]
    pub route_source: Option<String>,
    #[serde(default)]
    pub endpoint_label: Option<String>,
    /// Where the sites see this person, as it was really observed.
    #[serde(default)]
    pub exit_country: Option<String>,
    pub verified: bool,
    pub latency_ms: Option<f64>,
    pub latency_measured_at: Option<String>,
    pub latency_age_seconds: Option<u64>,
    pub speed_test_mbps: Option<f64>,
    pub speed_test_measured_at: Option<String>,
    pub speed_test_age_seconds: Option<u64>,
    pub measurement_source: String,
    pub measurement_scope: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DesktopTrafficStatus {
    Measured,
    Warming,
    Unavailable,
    Stale,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DesktopTrayTraffic {
    pub status: DesktopTrafficStatus,
    pub download_bytes_per_second: Option<f64>,
    pub upload_bytes_per_second: Option<f64>,
    pub measured_at_unix_ms: Option<u64>,
    #[serde(default)]
    pub sample_seconds: Option<f64>,
    pub age_seconds: Option<u64>,
    pub source: Option<String>,
    pub scope: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DesktopTrayStatus {
    pub routing_mode: Option<String>,
    pub selected_endpoint: Option<String>,
    pub observed_at_unix_ms: u64,
    pub active: Option<DesktopTrayRoute>,
    pub groups: Vec<DesktopTrayRoute>,
    pub traffic: DesktopTrayTraffic,
}

fn valid_text(value: &str, limit: usize) -> bool {
    value.len() <= limit && !value.chars().any(char::is_control)
}

fn valid_number(value: Option<f64>) -> bool {
    value.is_none_or(|value| value.is_finite() && (0.0..=f64::MAX / 8.0).contains(&value))
}

impl DesktopTrayStatus {
    pub(super) fn validate(&self) -> Result<(), String> {
        if self.groups.len() > 128
            || self
                .routing_mode
                .iter()
                .chain(self.selected_endpoint.iter())
                .any(|value| !valid_text(value, 512))
        {
            return Err("Некорректная сводка маршрутов BezVPN".into());
        }
        let mut groups = BTreeSet::new();
        for route in self.active.iter().chain(self.groups.iter()) {
            if !valid_text(&route.group, 256)
                || !valid_text(&route.role, 512)
                || route.endpoint.as_ref().is_some_and(|endpoint| {
                    endpoint.trim().is_empty() || !valid_text(endpoint, 512)
                })
                || route
                    .endpoint_label
                    .iter()
                    .chain(route.exit_country.iter())
                    .chain(route.route_source.iter())
                    .chain(route.latency_measured_at.iter())
                    .chain(route.speed_test_measured_at.iter())
                    .any(|value| !valid_text(value, 512))
                || !valid_number(route.latency_ms)
                || !valid_number(route.speed_test_mbps)
                || route.measurement_source != "endpoint-diagnostics"
                || route.measurement_scope != "endpoint"
            {
                return Err("Некорректные наблюдения маршрута BezVPN".into());
            }
        }
        for route in &self.groups {
            if route.group.is_empty() || !groups.insert(&route.group) {
                return Err("Неоднозначная группа маршрутов BezVPN".into());
            }
        }
        let traffic = &self.traffic;
        if !valid_number(traffic.download_bytes_per_second)
            || !valid_number(traffic.upload_bytes_per_second)
            || !valid_number(traffic.sample_seconds)
            || traffic
                .source
                .as_ref()
                .is_some_and(|source| !valid_text(source, 128))
            || traffic.scope != "client-process"
        {
            return Err("Некорректные счётчики трафика BezVPN".into());
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct DesktopTrayContext<'a> {
    pub busy: bool,
    pub api_error: Option<&'a str>,
    pub action_message: Option<&'a str>,
    pub action_failed: bool,
    pub now_unix_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CompactMacTrayView {
    /// The two-axis image owns a fixed-width status item; text is accessibility-only.
    pub button_title: String,
    pub icon_plan: IconPlan,
    pub accessibility_label: String,
    pub tooltip: String,
    pub menu: Vec<DesktopMenuNode>,
    pub tooltips: BTreeMap<String, String>,
}

fn text(value: &str) -> String {
    value
        .chars()
        .take(600)
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .collect()
}

fn label(value: &str) -> String {
    let value = text(value);
    if value.chars().count() > 115 {
        value.chars().take(114).chain(['…']).collect()
    } else {
        value
    }
}

pub(super) fn node(id: &str, kind: &str, label: impl Into<String>) -> DesktopMenuNode {
    DesktopMenuNode {
        id: id.into(),
        kind: kind.into(),
        label: label.into(),
        enabled: kind == "submenu",
        checked: false,
        payload: None,
        local: None,
        children: Vec::new(),
    }
}

fn local(id: &str, label: &str, action: &str) -> DesktopMenuNode {
    let mut result = node(id, "action", label);
    result.enabled = true;
    result.local = Some(action.into());
    result
}

fn contains_local(nodes: &[DesktopMenuNode], action: &str) -> bool {
    nodes
        .iter()
        .any(|node| node.local.as_deref() == Some(action) || contains_local(&node.children, action))
}

fn disabled_api_actions(nodes: &mut [DesktopMenuNode], disconnected: bool) {
    for node in nodes {
        if let Some(p) = &node.payload {
            let allowed = matches!(
                p["action"].as_str(),
                Some(
                    "off"
                        | "endpoint"
                        | "endpoint-auto-ping"
                        | "endpoint-auto-speed"
                        | "endpoint-auto-balanced"
                        | "check"
                )
            ) || (p["action"] == "connection" && p["value"] == "off");
            node.enabled &= !disconnected && allowed;
        }
        disabled_api_actions(&mut node.children, disconnected);
    }
}

fn connection_label(connection: &str) -> &'static str {
    match connection {
        "off" => "Выключено",
        "local" => "Локальный прокси",
        "global" | "http" | "socks" => "Системный прокси",
        "vpn" => "VPN",
        "smart-dns" => "Smart DNS",
        _ => "Подключение неизвестно",
    }
}

fn routing_label(snapshot: &DesktopTraySnapshot) -> String {
    match snapshot.routing.mode.as_deref() {
        Some("smart") => "Smart",
        Some("all" | "full") => "Full",
        Some("ru" | "except-ru") => "Кроме РФ",
        Some("custom") => "Мои правила",
        _ => "Маршрутизация неизвестна",
    }
    .into()
}

fn age(age: Option<u64>, elapsed: u64) -> String {
    match age.map(|age| age.saturating_add(elapsed)) {
        Some(seconds) if seconds < 60 => format!("{seconds} с назад"),
        Some(seconds) if seconds < 3_600 => format!("{} мин назад", seconds / 60),
        Some(seconds) if seconds < 86_400 => format!("{} ч назад", seconds / 3_600),
        Some(seconds) => format!("{} дн назад", seconds / 86_400),
        None => "без даты".into(),
    }
}

fn route_name(route: &DesktopTrayRoute) -> String {
    if !route.verified {
        return "не подтверждён".into();
    }
    match route.endpoint.as_deref() {
        Some("direct") => "напрямую".into(),
        Some("block" | "blocked" | "blackhole") => "заблокировано".into(),
        Some(endpoint) => route
            .endpoint_label
            .as_ref()
            .filter(|name| !name.trim().is_empty())
            .cloned()
            .unwrap_or_else(|| endpoint_name(endpoint, route.exit_country.as_deref())),
        None => "не определён".into(),
    }
}
fn endpoint_name(endpoint: &str, country: Option<&str>) -> String {
    if let Some(country) = country {
        return country.into();
    }
    let prefix = endpoint.split(['-', '_']).next().unwrap_or_default();
    match prefix.to_ascii_lowercase().as_str() {
        "fi" => "Финляндия".into(),
        "de" => "Германия".into(),
        "us" => "США".into(),
        "nl" => "Нидерланды".into(),
        "fr" => "Франция".into(),
        "gb" | "uk" => "Великобритания".into(),
        _ => "подключённый сервер".into(),
    }
}
fn group_name(route: &DesktopTrayRoute) -> String {
    let role = route.role.trim();
    match role.to_ascii_lowercase().as_str() {
        "ai" => "ИИ".into(),
        "claude" => "Claude".into(),
        "openai" => "OpenAI".into(),
        "video" => "Видео".into(),
        "default" | "other" | "остальное" => "Остальное".into(),
        "main" | "primary" => "Основной маршрут".into(),
        _ if role.is_empty() => "Группа маршрутов".into(),
        _ => role.into(),
    }
}

/// The server, and the country of its exit where the name does not tell it.
fn server(route: &DesktopTrayRoute) -> String {
    let name = route_name(route);
    match &route.exit_country {
        Some(country) if route.verified && !name.contains(country.as_str()) => {
            format!("{name} · выход: {country}")
        }
        _ => name,
    }
}

fn has_endpoint_measurements(route: &DesktopTrayRoute) -> bool {
    route.verified
        && route.endpoint.as_deref().is_some_and(|endpoint| {
            !matches!(endpoint, "direct" | "block" | "blocked" | "blackhole")
        })
}

fn latency(route: &DesktopTrayRoute, elapsed: u64) -> String {
    if !has_endpoint_measurements(route) {
        return "нет данных".into();
    }
    route
        .latency_ms
        .map(|value| {
            format!(
                "{value:.0} мс ({})",
                age(route.latency_age_seconds, elapsed)
            )
        })
        .unwrap_or_else(|| "нет данных".into())
}

fn speed_test(route: &DesktopTrayRoute, elapsed: u64) -> String {
    if !has_endpoint_measurements(route) {
        return "нет данных".into();
    }
    route
        .speed_test_mbps
        .map(|value| {
            format!(
                "{value:.1} Мбит/с ({})",
                age(route.speed_test_age_seconds, elapsed)
            )
        })
        .unwrap_or_else(|| "нет данных".into())
}

fn route_tooltip(route: &DesktopTrayRoute, elapsed: u64) -> String {
    let mut lines = vec![
        format!(
            "Маршрут: {}",
            if route.verified {
                "подтверждён"
            } else {
                "не подтверждён"
            }
        ),
        format!("Выход: {}", server(route)),
        format!("Задержка: {}", latency(route, elapsed)),
        format!("Последний замер скорости: {}", speed_test(route, elapsed)),
        "Замеры относятся к выходу; несколько групп могут использовать один выход.".into(),
        format!("Источник: {}", route.measurement_source),
    ];
    if let Some(value) = &route.latency_measured_at {
        lines.push(format!("Проверка задержки: {value}"));
    }
    if let Some(value) = &route.speed_test_measured_at {
        lines.push(format!("Замер скорости: {value}"));
    }
    lines.join("\n")
}

fn rate(value: Option<f64>) -> String {
    let Some(value) = value else {
        return "—".into();
    };
    let bits = value * 8.0;
    if bits >= 1_000_000.0 {
        format!("{:.1} Мбит/с", bits / 1_000_000.0)
    } else if bits >= 1_000.0 {
        format!("{:.0} Кбит/с", bits / 1_000.0)
    } else {
        format!("{bits:.0} бит/с")
    }
}

fn traffic_label(
    traffic: Option<&DesktopTrayTraffic>,
    context: DesktopTrayContext<'_>,
    elapsed: u64,
) -> String {
    let Some(traffic) = traffic else {
        return "Трафик BezVPN: нет счётчиков".into();
    };
    let timestamp_fresh = traffic.measured_at_unix_ms.is_some_and(|measured_at| {
        measured_at <= context.now_unix_ms
            && context.now_unix_ms - measured_at <= LIVE_TRAFFIC_MAX_AGE_SECONDS * 1_000
    });
    let age_fresh = traffic
        .age_seconds
        .is_some_and(|age| age.saturating_add(elapsed) <= LIVE_TRAFFIC_MAX_AGE_SECONDS);
    let measured = traffic.status == DesktopTrafficStatus::Measured
        && context.api_error.is_none()
        && timestamp_fresh
        && age_fresh
        && traffic
            .source
            .as_deref()
            .is_some_and(|source| !source.is_empty())
        && (traffic.download_bytes_per_second.is_some()
            || traffic.upload_bytes_per_second.is_some());
    if measured {
        return format!(
            "Трафик BezVPN: ↓ {} · ↑ {}",
            rate(traffic.download_bytes_per_second),
            rate(traffic.upload_bytes_per_second)
        );
    }
    match traffic.status {
        DesktopTrafficStatus::Warming if context.api_error.is_none() => {
            "Трафик BezVPN: собираю данные…".into()
        }
        DesktopTrafficStatus::Measured | DesktopTrafficStatus::Stale => {
            "Трафик BezVPN: данные устарели".into()
        }
        _ => "Трафик BezVPN: нет счётчиков".into(),
    }
}

/// The stage label of a connection change the client reports as running.
fn transition_stage(snapshot: Option<&DesktopTraySnapshot>) -> Option<String> {
    snapshot
        .filter(|snapshot| snapshot.transition_active())
        .map(|snapshot| text(&snapshot.status_label))
        .filter(|stage| !stage.trim().is_empty())
}

pub fn compact_mac_tray_view(
    snapshot: Option<&DesktopTraySnapshot>,
    context: DesktopTrayContext<'_>,
) -> CompactMacTrayView {
    let mut menu = Vec::new();
    let mut tooltips = BTreeMap::new();
    let mut details = Vec::new();
    let status = snapshot.and_then(|snapshot| snapshot.tray_status.as_ref());
    let elapsed = status
        .map(|status| {
            context
                .now_unix_ms
                .saturating_sub(status.observed_at_unix_ms)
                / 1_000
        })
        .unwrap_or(0);
    let stage = transition_stage(snapshot);
    // Whether it works, in the words of the page. A stage has a line of its own.
    let summary = match snapshot {
        _ if context.api_error.is_some() => "Состояние BezVPN недоступно".into(),
        None => "Получаю состояние BezVPN…".into(),
        Some(_) if stage.is_some() => "Меняю подключение…".into(),
        Some(snapshot) => text(&snapshot.status_label),
    };
    menu.push(node("compact-summary", "status", label(&summary)));
    let mode = snapshot.map(|snapshot| match snapshot.connection.as_str() {
        "off" => format!("Выключено · {} сохранён", routing_label(snapshot)),
        connection => format!(
            "{} · {}",
            routing_label(snapshot),
            connection_label(connection)
        ),
    });
    if let Some(mode) = &mode {
        menu.push(node("compact-mode", "status", label(mode)));
    }
    // A change reported by the client names its stage; only an unexplained wait is generic.
    let changing = context.busy || stage.is_some();
    if let Some(stage) = &stage {
        menu.push(node("compact-busy", "status", label(stage)));
    } else if context.busy {
        menu.push(node("compact-busy", "status", "Выполняется действие…"));
    } else if context.action_failed {
        let message = context
            .action_message
            .map(text)
            .filter(|message| !message.trim().is_empty())
            .unwrap_or_else(|| "Не удалось выполнить действие".into());
        menu.push(node("compact-action-error", "status", label(&message)));
        if let Some(message) = context.action_message {
            tooltips.insert("compact-action-error".into(), text(message));
        }
    }
    if let Some(item) =
        snapshot.and_then(|s| s.protection_menu(context.now_unix_ms, context.api_error.is_none()))
    {
        menu.push(item);
    }
    if let Some((_, verified)) = snapshot.and_then(|s| s.lan_discovery).filter(|(at, _)| {
        context.api_error.is_none()
            && context
                .now_unix_ms
                .checked_sub(*at)
                .is_some_and(|age| age < 60_000)
    }) {
        let message = if snapshot.is_some_and(|s| s.router_carries) {
            "VPN держит роутер, компьютер ему уступает"
        } else if verified {
            "Smart DNS роутера · подтверждён"
        } else {
            "Smart DNS роутера · подпись не проверена"
        };
        menu.push(node("lan-smartdns", "status", message));
    }
    let off = snapshot.is_some_and(|snapshot| snapshot.connection == "off");
    let active = status
        .and_then(|status| status.active.as_ref())
        .filter(|_| !off);
    let primary_name = active.map(server).unwrap_or_else(|| {
        if off {
            "выключен".into()
        } else {
            "не определён".into()
        }
    });
    let choice = snapshot.and_then(|snapshot| {
        let selected = status?.selected_endpoint.as_deref()?;
        let exits = snapshot.menu.iter().find(|node| node.id == "endpoint")?;
        exits.children.iter().find(|row| {
            row.checked
                && row.payload.as_ref().is_some_and(|payload| {
                    payload["action"] == "endpoint" && payload["value"] == selected
                })
        })
    });
    let primary = match choice {
        _ if context.api_error.is_some() => format!("Последний основной выход: {primary_name}"),
        Some(row) if active.is_none() && !off => {
            format!("Выбран выход: {} · трафик не подтверждён", row.label)
        }
        _ => format!("Основной выход: {primary_name}"),
    };
    menu.push(node("compact-primary", "status", label(&primary)));
    let measurements = active
        .map(|route| {
            format!(
                "Задержка: {} · замер скорости: {}",
                latency(route, elapsed),
                speed_test(route, elapsed)
            )
        })
        .unwrap_or_else(|| "Задержка и замер скорости: нет данных".into());
    let measurement_line = if active.is_none() && choice.is_some() && !off {
        String::new()
    } else {
        menu.push(node("compact-measurements", "status", label(&measurements)));
        format!("\n{measurements}")
    };
    if let Some(route) = active {
        let tooltip = route_tooltip(route, elapsed);
        tooltips.insert("compact-primary".into(), tooltip.clone());
        tooltips.insert("compact-measurements".into(), tooltip);
    }
    let traffic = traffic_label(status.map(|status| &status.traffic), context, elapsed);
    menu.push(node("compact-traffic", "status", traffic.clone()));
    let mut traffic_tooltip = String::from(
        "Текущий трафик процесса Xray в BezVPN. Это не скорость всей сети и не результат теста канала.",
    );
    if let Some(status) = status {
        if let Some(source) = &status.traffic.source {
            traffic_tooltip.push_str(&format!("\nИсточник: {source}"));
        }
        if let Some(seconds) = status.traffic.sample_seconds {
            traffic_tooltip.push_str(&format!("\nОкно измерения: {seconds} с"));
        }
        traffic_tooltip.push_str(&format!(
            "\nВозраст: {}",
            age(status.traffic.age_seconds, elapsed)
        ));
    }
    tooltips.insert("compact-traffic".into(), traffic_tooltip);

    let mut groups = node(
        "compact-groups",
        "submenu",
        if context.api_error.is_some() {
            "Выходы групп · последние данные"
        } else {
            "Выходы групп"
        },
    );
    if let Some(status) = status {
        for (index, route) in status.groups.iter().enumerate() {
            let id = format!("compact-group-{index}");
            let role = group_name(route);
            let mut title = format!(
                "{}{} → {}",
                if context.api_error.is_some() {
                    "Последнее: "
                } else {
                    ""
                },
                role,
                server(route)
            );
            match route.route_source.as_deref() {
                Some("guard-tcp") => title.push_str(" · Правило с защитой"),
                Some("manual") | Some("manual-override") => title.push_str(" · Вручную"),
                _ => {}
            }
            if has_endpoint_measurements(route) {
                title.push_str(&format!(
                    " · {} · замер {}",
                    latency(route, elapsed),
                    speed_test(route, elapsed)
                ));
            }
            groups.children.push(node(&id, "status", label(&title)));
            let historical = if context.api_error.is_some() {
                "Последние сохранённые данные; текущий маршрут не подтверждён.\n"
            } else {
                ""
            };
            tooltips.insert(
                id,
                format!("{historical}{title}\n{}", route_tooltip(route, elapsed)),
            );
        }
    }
    if groups.children.is_empty() {
        groups.children.push(node(
            "compact-groups-unavailable",
            "status",
            "Подтверждённые маршруты пока недоступны",
        ));
    }
    menu.push(groups);
    menu.push(node("compact-actions-separator", "separator", ""));

    if let Some(snapshot) = snapshot {
        if off {
            let option = |mode: &str| {
                snapshot
                    .menu
                    .iter()
                    .find(|node| node.id == "connection")?
                    .children
                    .iter()
                    .find(|node| {
                        node.enabled
                            && node.payload.as_ref().is_some_and(|p| {
                                p["action"] == "connection"
                                    && p["value"] == mode
                                    && p.get("transport").is_none()
                            })
                    })
            };
            let mode = crate::policy::connection_check::preferred_mode(true, |mode| {
                option(mode).is_some()
            });
            if let Some(action) = option(mode) {
                let mut on = action.clone();
                on.id = "compact-on".into();
                on.label = format!("Включить · {}", connection_label(mode));
                menu.push(on);
            }
        }
        let mut used = BTreeSet::new();
        for id in [
            "probe-progress",
            "probe-choice",
            "open",
            "routing",
            "connection",
            "endpoint",
            "off",
        ] {
            if let Some(original) = snapshot.menu.iter().find(|node| node.id == id) {
                let mut item = original.clone();
                if id == "endpoint" {
                    item.label = "Выбрать выход · последние проверки".into();
                    let mut check = node("compact-check", "action", "Проверить все выходы");
                    check.enabled = item.enabled && !off;
                    check.payload = Some(serde_json::json!({"action":"check"}));
                    let mut smart = node(
                        "compact-smart",
                        "action",
                        "Проверить все и применить правила Авто",
                    );
                    smart.enabled = check.enabled && choice.is_none();
                    smart.payload = Some(serde_json::json!({"action":"check-smart"}));
                    item.children.insert(0, smart);
                    item.children.insert(0, check);
                }
                used.insert(original.id.clone());
                menu.push(item);
            }
        }
        for original in &snapshot.menu {
            if used.contains(&original.id)
                || original.local.as_deref() == Some("quit")
                || original.kind == "separator"
            {
                continue;
            }
            // Repeated status lines carry no new information in the compact menu.
            if matches!(original.id.as_str(), "status" | "connection-state") {
                continue;
            }
            details.push(original.clone());
        }
    }
    if !contains_local(&menu, "open") && !contains_local(&details, "open") {
        menu.push(local("compact-open", "Открыть BezVPN", "open"));
    }
    if let Some(message) = context.action_message {
        details.push(node("compact-last-action", "status", "Последнее действие"));
        tooltips.insert("compact-last-action".into(), text(message));
    }
    if let Some(error) = context.api_error {
        details.push(node(
            "compact-api-error",
            "status",
            "Ошибка связи с клиентом",
        ));
        tooltips.insert("compact-api-error".into(), text(error));
    }
    if !contains_local(&menu, "refresh") && !contains_local(&details, "refresh") {
        details.push(local("compact-refresh", "Обновить состояние", "refresh"));
    }
    let mut more = node("compact-details", "submenu", "Подробнее");
    more.children = details;
    menu.push(more);
    menu.push(local("compact-logs", "Открыть журнал BezVPN", "logs"));
    menu.push(node("compact-exit-separator", "separator", ""));
    if let Some(quit) = snapshot.and_then(|snapshot| {
        snapshot
            .menu
            .iter()
            .find(|node| node.local.as_deref() == Some("quit"))
    }) {
        menu.push(quit.clone());
    } else if !contains_local(&menu, "quit") {
        menu.push(local("compact-quit", "Закрыть трей", "quit"));
    }
    if changing || context.api_error.is_some() {
        disabled_api_actions(&mut menu, context.api_error.is_some());
    }
    let icon_plan = icon_plan(&IconState::observe(
        snapshot,
        changing,
        context.api_error.is_some(),
    ));
    let accessibility_label = format!("{summary}. {}. {primary}", icon_plan.accessibility_label);
    let mode = mode.map(|mode| format!("\n{mode}")).unwrap_or_default();
    let mut tooltip = format!("BezVPN\n{summary}{mode}\n{primary}{measurement_line}\n{traffic}");
    if context.api_error.is_some() {
        tooltip
            .push_str("\nМаршруты ниже — последние данные, не подтверждение текущего соединения");
    }
    match &stage {
        Some(stage) => tooltip.push_str(&format!("\n{stage}")),
        None if context.busy => tooltip.push_str("\nВыполняется действие"),
        None => {}
    }
    if let Some(error) = context.api_error {
        tooltip.push_str(&format!("\n{}", text(error)));
    }
    CompactMacTrayView {
        button_title: String::new(),
        icon_plan,
        accessibility_label,
        tooltip,
        menu,
        tooltips,
    }
}

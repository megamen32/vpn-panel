//! The one tray menu of every system: how BezVPN is doing,
//! what goes through the VPN and through which server. All else is on the page.
//! Metrics are observations, never inferred from a selected endpoint or a mode.
use super::icon::{icon_plan, IconPlan, IconState};
use super::turn::Turn;
use super::{groups, hints, DesktopMenuNode, DesktopTraySnapshot};
use crate::policy::route_mode::limited;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;

const LIVE_TRAFFIC_MAX_AGE_SECONDS: u64 = 15;

/// A server that this group may use, with its latest check.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrayChoice {
    pub id: String,
    pub label: String,
    #[serde(default)]
    pub latency_ms: Option<f64>,
    #[serde(default)]
    pub reachable: Option<bool>,
}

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
    /// "auto" or the server that the person chose for this group.
    #[serde(default)]
    pub selected: Option<String>,
    #[serde(default)]
    pub choices: Vec<TrayChoice>,
    /// Why the automatic choice is on this server.
    #[serde(default)]
    pub why: Option<String>,
    /// The router above carries the VPN for these sites.
    #[serde(default)]
    pub at_router: bool,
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
                    .chain(route.selected.iter())
                    .chain(route.why.iter())
                    .any(|value| !valid_text(value, 512))
                || route.choices.len() > 256
                || route.choices.iter().any(|choice| {
                    choice.id.is_empty()
                        || !valid_text(&choice.id, 256)
                        || !valid_text(&choice.label, 512)
                        || !valid_number(choice.latency_ms)
                })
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

/// What the tray itself knows beside the state of the client.
#[derive(Clone, Copy, Debug, Default)]
pub struct DesktopTrayContext<'a> {
    pub turn: Option<&'a Turn>,
    pub api_error: Option<&'a str>,
    /// The last choice failed and the person has not made another one.
    pub failure: Option<&'a str>,
    pub now_unix_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TrayView {
    pub icon_plan: IconPlan,
    pub accessibility_label: String,
    pub tooltip: String,
    pub menu: Vec<DesktopMenuNode>,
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

pub(super) fn label(value: &str) -> String {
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
        hint: None,
    }
}

fn local(id: &str, label: &str, action: &str) -> DesktopMenuNode {
    let mut result = node(id, "action", label);
    result.enabled = true;
    result.local = Some(action.into());
    result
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
fn transition_stage(snapshot: &DesktopTraySnapshot) -> Option<String> {
    Some(text(&snapshot.status_label))
        .filter(|stage| snapshot.transition_active() && !stage.trim().is_empty())
}

/// The first line: the most important thing now, and only that.
fn summary(snapshot: Option<&DesktopTraySnapshot>, context: DesktopTrayContext<'_>) -> String {
    let waiting = context.turn.and_then(Turn::says);
    let Some(snapshot) = snapshot.filter(|_| context.api_error.is_none()) else {
        return match context.api_error {
            Some(_) => "Нет связи с BezVPN".into(),
            None => "Получаю состояние BezVPN…".into(),
        };
    };
    let stage = transition_stage(snapshot);
    match (waiting, stage, context.failure) {
        (_, Some(stage), _) => stage,
        (Some(waiting), ..) => waiting.into(),
        (_, _, Some(failure)) if !failure.trim().is_empty() => text(failure),
        // Without the VPN a person needs no more than that, though programs may
        // still use the proxy.
        _ if matches!(snapshot.connection.as_str(), "off" | "local") => "Выключено".into(),
        _ => text(&snapshot.status_label),
    }
}

fn shared<'a>(snapshot: &'a DesktopTraySnapshot, id: &str) -> Option<&'a DesktopMenuNode> {
    snapshot.menu.iter().find(|node| node.id == id)
}

/// The choice of what goes through the VPN, and the person's own list of
/// rules when that is what is on.
fn modes(snapshot: &DesktopTraySnapshot) -> Vec<DesktopMenuNode> {
    let own = (snapshot.routing.mode.as_deref() == Some("custom")
        && !matches!(snapshot.connection.as_str(), "off" | "local"))
    .then(|| DesktopMenuNode {
        checked: true,
        ..hints::with(
            node("mode:custom", "status", "Мои правила"),
            hints::OWN_RULES,
        )
    });
    // A connection chosen by hand may be unable to do what the rules say.
    let rules = snapshot.routing.mode.as_deref().unwrap_or("");
    let note = limited(rules, &snapshot.connection).map(|_| {
        let text = "Smart DNS ведёт только сайты из «Умного». Выберите режим ещё раз";
        node("mode:limited", "status", text)
    });
    let shared = shared(snapshot, "mode").map_or(&[][..], |row| row.children.as_slice());
    note.into_iter()
        .chain(shared.iter().map(|row| DesktopMenuNode {
            hint: hints::mode(&row.id, snapshot.socks, snapshot.connection == "off"),
            ..row.clone()
        }))
        .chain(own)
        .collect()
}

fn available(node: DesktopMenuNode, usable: &impl Fn(&Value) -> bool) -> DesktopMenuNode {
    DesktopMenuNode {
        enabled: node.enabled && node.payload.as_ref().is_none_or(usable),
        children: node
            .children
            .into_iter()
            .map(|child| available(child, usable))
            .collect(),
        ..node
    }
}

pub fn tray_view(
    snapshot: Option<&DesktopTraySnapshot>,
    context: DesktopTrayContext<'_>,
) -> TrayView {
    let current = snapshot.filter(|_| context.api_error.is_none());
    let status = snapshot.and_then(|snapshot| snapshot.tray_status.as_ref());
    let off = snapshot.is_some_and(|snapshot| snapshot.connection == "off");
    let summary = summary(snapshot, context);
    let blocked = |route: &DesktopTrayRoute| current.is_some_and(|now| now.blocks(&route.group));
    let routes = status
        .filter(|_| !off)
        .map_or(&[][..], |status| status.groups.as_slice());
    let section = |id: &str, title: &str, hint: &str, rows: Vec<DesktopMenuNode>| {
        let head = [
            node(&format!("{id}-line"), "separator", ""),
            hints::with(node(&format!("{id}-title"), "status", title), hint),
        ];
        let head = head.into_iter().filter(|_| !rows.is_empty());
        head.chain(rows.iter().cloned()).collect::<Vec<_>>()
    };
    let rows = routes
        .iter()
        .map(|route| groups::menu(route, blocked(route)))
        .collect::<Vec<_>>();
    let usable = |choice: &Value| {
        context.api_error.is_none() && context.turn.is_none_or(|turn| turn.accepts(choice))
    };
    let menu = std::iter::once(node("summary", "status", label(&summary)))
        .chain(section(
            "mode",
            "Что через VPN",
            hints::MODES,
            snapshot.map_or(vec![], modes),
        ))
        .chain(section("servers", "Через какой сервер", hints::AUTO, rows))
        .chain([
            node("actions-line", "separator", ""),
            hints::with(local("open", "Открыть BezVPN", "open"), hints::OPEN),
            hints::with(local("quit", "Выйти из BezVPN", "quit"), hints::QUIT),
        ])
        .map(|row| available(row, &usable))
        .collect();
    let changing = context.turn.is_some_and(Turn::changing)
        || snapshot.is_some_and(DesktopTraySnapshot::transition_active);
    let icon_plan = icon_plan(&IconState::observe(
        snapshot,
        changing,
        context.api_error.is_some(),
    ));
    let elapsed = status.map_or(0, |status| {
        context
            .now_unix_ms
            .saturating_sub(status.observed_at_unix_ms)
            / 1_000
    });
    let first = routes
        .first()
        .filter(|_| current.is_some())
        .map(|route| groups::title(route, blocked(route)));
    let traffic = current
        .filter(|_| !off)
        .and(status)
        .map(|status| traffic_label(Some(&status.traffic), context, elapsed));
    let reason = context.api_error.map(text);
    let tooltip = [Some(format!("BezVPN: {summary}")), first, traffic, reason]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join("\n");
    TrayView {
        accessibility_label: format!("{summary}. {}", icon_plan.accessibility_label),
        icon_plan,
        tooltip,
        menu,
    }
}

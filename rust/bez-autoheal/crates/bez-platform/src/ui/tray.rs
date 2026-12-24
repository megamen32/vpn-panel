//! Pure view model for the Bez macOS menu-bar tray.
//!
//! The legacy tray fetched status and executed CLI commands itself.  This
//! module keeps the visible labels, ordering, and command vocabulary while
//! accepting snapshots from an adapter and returning render-neutral menu
//! data.  It deliberately has no process, filesystem, network, or macOS API
//! dependency.

use serde::{de, Deserialize, Deserializer, Serialize, Serializer};
use std::collections::BTreeMap;
use std::fmt;

mod compact;
pub mod icon;
pub use compact::{
    compact_mac_tray_view, CompactMacTrayView, DesktopTrafficStatus, DesktopTrayContext,
    DesktopTrayRoute, DesktopTrayStatus, DesktopTrayTraffic,
};

pub type EndpointId = String;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TrayError {
    EmptyField(&'static str),
    InvalidValue { field: &'static str, value: String },
    NonFiniteMeasurement(&'static str),
}

impl fmt::Display for TrayError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyField(field) => write!(formatter, "tray field {field} is empty"),
            Self::InvalidValue { field, value } => {
                write!(formatter, "tray field {field} has invalid value {value}")
            }
            Self::NonFiniteMeasurement(field) => {
                write!(formatter, "tray measurement {field} is not finite")
            }
        }
    }
}

impl std::error::Error for TrayError {}

/// Connection modes accepted by the legacy `connection` command.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ConnectionMode {
    Off,
    Http,
    Socks,
    Vpn,
    SmartDns,
    Local,
    Unknown,
    Other(String),
}

impl ConnectionMode {
    pub fn from_legacy(value: &str) -> Result<Self, TrayError> {
        if value.trim().is_empty() {
            return Err(TrayError::EmptyField("connection"));
        }
        Ok(match value {
            "off" => Self::Off,
            "http" => Self::Http,
            "socks" => Self::Socks,
            "vpn" => Self::Vpn,
            "smart-dns" => Self::SmartDns,
            "local" => Self::Local,
            "unknown" => Self::Unknown,
            value => Self::Other(value.to_owned()),
        })
    }

    fn legacy_value(&self) -> &str {
        match self {
            Self::Off => "off",
            Self::Http => "http",
            Self::Socks => "socks",
            Self::Vpn => "vpn",
            Self::SmartDns => "smart-dns",
            Self::Local => "local",
            Self::Unknown => "unknown",
            Self::Other(value) => value,
        }
    }

    pub fn label(&self) -> String {
        match self {
            Self::Off => "Off".to_owned(),
            Self::Http => "Global · HTTP".to_owned(),
            Self::Socks => "Global · SOCKS".to_owned(),
            Self::Vpn => "VPN".to_owned(),
            Self::SmartDns => "Smart DNS".to_owned(),
            Self::Local => "Local (HTTP + SOCKS)".to_owned(),
            Self::Unknown => "Подключение не определено".to_owned(),
            Self::Other(value) => value.clone(),
        }
    }

    pub fn is_active(&self) -> bool {
        !matches!(self, Self::Off | Self::Unknown)
    }

    pub fn icon_mode(&self) -> TrayIconMode {
        match self {
            Self::Off => TrayIconMode::Off,
            Self::Http | Self::Socks => TrayIconMode::Global,
            Self::Vpn => TrayIconMode::Vpn,
            Self::Local => TrayIconMode::Local,
            Self::SmartDns | Self::Unknown | Self::Other(_) => TrayIconMode::Plain,
        }
    }
}

impl Serialize for ConnectionMode {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.legacy_value())
    }
}

impl<'de> Deserialize<'de> for ConnectionMode {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::from_legacy(&value).map_err(de::Error::custom)
    }
}

/// Routing profile names retained from the web UI and CLI.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RoutingProfile {
    Smart,
    All,
    Full,
    ExceptRu,
    Custom,
    Other(String),
}

impl RoutingProfile {
    pub fn from_legacy(value: &str) -> Result<Self, TrayError> {
        if value.trim().is_empty() {
            return Err(TrayError::EmptyField("profile"));
        }
        Ok(match value {
            "smart" => Self::Smart,
            "all" => Self::All,
            "full" => Self::Full,
            "ru" => Self::ExceptRu,
            "custom" => Self::Custom,
            value => Self::Other(value.to_owned()),
        })
    }

    fn legacy_value(&self) -> &str {
        match self {
            Self::Smart => "smart",
            Self::All => "all",
            Self::Full => "full",
            Self::ExceptRu => "ru",
            Self::Custom => "custom",
            Self::Other(value) => value,
        }
    }

    /// The old tray displayed the API's `full` value as the `all` profile.
    pub fn normalized(&self) -> Self {
        match self {
            Self::Full => Self::All,
            value => value.clone(),
        }
    }

    pub fn label(&self) -> String {
        match self.normalized() {
            Self::Smart => "Smart".to_owned(),
            Self::All => "Full".to_owned(),
            Self::ExceptRu => "Except RU".to_owned(),
            Self::Custom => "Custom".to_owned(),
            Self::Other(value) => value,
            Self::Full => unreachable!("full is normalized before labelling"),
        }
    }
}

impl Serialize for RoutingProfile {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.legacy_value())
    }
}

impl<'de> Deserialize<'de> for RoutingProfile {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::from_legacy(&value).map_err(de::Error::custom)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum TrayIconMode {
    Off,
    Global,
    Local,
    Vpn,
    Plain,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ActiveRouteInput {
    pub tag: EndpointId,
    pub role: String,
    pub primary: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct EndpointSnapshotInput {
    pub selected: Option<EndpointId>,
    pub candidates: Vec<EndpointId>,
    pub primary: Option<EndpointId>,
    pub routes: Vec<ActiveRouteInput>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct EndpointMeasurementInput {
    pub reachable: Option<bool>,
    #[serde(rename = "checkedAt")]
    pub checked_at: Option<String>,
    #[serde(rename = "latencyMs")]
    pub latency_ms: Option<f64>,
    #[serde(rename = "speedMbps")]
    pub speed_mbps: Option<f64>,
    #[serde(rename = "speedCheckedAt")]
    pub speed_checked_at: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CliUpdateInput {
    #[serde(rename = "currentVersion")]
    pub current_version: String,
    #[serde(rename = "latestVersion")]
    pub latest_version: Option<String>,
    #[serde(rename = "updateAvailable")]
    pub update_available: bool,
    #[serde(rename = "autoUpdateEnabled")]
    pub auto_update_enabled: bool,
    pub state: String,
    pub error: Option<String>,
    #[serde(rename = "checkedAt")]
    pub checked_at: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct HostsStatusInput {
    pub summary: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TrayInput {
    pub endpoint: EndpointSnapshotInput,
    pub profile: RoutingProfile,
    pub connection: Option<ConnectionMode>,
    #[serde(default)]
    pub measurements: BTreeMap<EndpointId, EndpointMeasurementInput>,
    #[serde(default)]
    pub network: Option<String>,
    #[serde(default)]
    pub cli_update: Option<CliUpdateInput>,
    #[serde(default)]
    pub hosts: Option<HostsStatusInput>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Default)]
pub struct MenuContext {
    pub selection_in_progress: bool,
    pub selecting_profile: bool,
    pub stopping_connection: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum EndpointSelection {
    AutoPing,
    AutoSpeed,
    AutoBalanced,
    Manual(EndpointId),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum HostAction {
    EnableAllCustom,
    DisableAllCustom,
    EnableOpenAi,
    DisableOpenAi,
    EnableProton,
    DisableProton,
    EnableClaude,
    DisableClaude,
    SyncManaged,
    SelectEdge(String),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum TrayAction {
    Refresh,
    ToggleAutoUpdate,
    SelectProfile(RoutingProfile),
    SelectConnection(ConnectionMode),
    SelectEndpoint(EndpointSelection),
    Host(HostAction),
    OpenWeb,
    Quit,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct MenuItemView {
    pub title: String,
    pub action: Option<TrayAction>,
    pub enabled: bool,
    pub checked: bool,
    pub tooltip: Option<String>,
    pub children: Vec<MenuItemView>,
}

impl MenuItemView {
    fn command(title: impl Into<String>, action: TrayAction) -> Self {
        Self {
            title: title.into(),
            action: Some(action),
            enabled: true,
            checked: false,
            tooltip: None,
            children: Vec::new(),
        }
    }

    fn status(title: impl Into<String>) -> Self {
        Self {
            title: title.into(),
            action: None,
            enabled: false,
            checked: false,
            tooltip: None,
            children: Vec::new(),
        }
    }

    fn submenu(title: impl Into<String>, children: Vec<MenuItemView>) -> Self {
        Self {
            title: title.into(),
            action: None,
            enabled: true,
            checked: false,
            tooltip: None,
            children,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ActivePathView {
    pub primary: Option<EndpointId>,
    pub routes: Vec<ActiveRouteInput>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TrayStatusView {
    pub connection: ConnectionMode,
    pub connection_label: String,
    pub profile: RoutingProfile,
    pub profile_label: String,
    pub primary_endpoint: String,
    pub state_label: String,
    pub tooltip: String,
    pub icon: TrayIconMode,
    pub active_path: ActivePathView,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TrayView {
    pub status: TrayStatusView,
    pub menu: Vec<MenuItemView>,
}

fn validate_measurement(
    endpoint: &str,
    measurement: &EndpointMeasurementInput,
) -> Result<(), TrayError> {
    for (field, value) in [
        ("latencyMs", measurement.latency_ms),
        ("speedMbps", measurement.speed_mbps),
    ] {
        if value.is_some_and(|number| !number.is_finite()) {
            return Err(TrayError::NonFiniteMeasurement(field));
        }
    }
    if endpoint.trim().is_empty() {
        return Err(TrayError::EmptyField("measurement endpoint"));
    }
    Ok(())
}

fn endpoint_order(snapshot: &EndpointSnapshotInput) -> Result<Vec<EndpointId>, TrayError> {
    let mut result = Vec::new();
    let mut all = snapshot.candidates.clone();
    for route in &snapshot.routes {
        if route.tag.trim().is_empty() {
            return Err(TrayError::EmptyField("endpoint route tag"));
        }
        if !all.iter().any(|endpoint| endpoint == &route.tag) {
            all.push(route.tag.clone());
        }
    }
    let mut add = |endpoint: &str| {
        if !endpoint.trim().is_empty() && !result.iter().any(|current| current == endpoint) {
            result.push(endpoint.to_owned());
        }
    };
    if let Some(primary) = &snapshot.primary {
        add(primary);
    }
    for endpoint in &all {
        if snapshot.routes.iter().any(|route| route.tag == *endpoint) {
            add(endpoint);
        }
    }
    for endpoint in &all {
        add(endpoint);
    }
    Ok(result)
}

fn endpoint_title(
    endpoint: &str,
    snapshot: &EndpointSnapshotInput,
    measurement: Option<&EndpointMeasurementInput>,
) -> (String, Option<String>) {
    let mut details = vec![endpoint.to_owned()];
    details.extend(
        snapshot
            .routes
            .iter()
            .filter(|route| route.tag == endpoint)
            .map(|route| route.role.clone()),
    );
    let mut timestamps = Vec::new();
    if let Some(measurement) = measurement {
        if let Some(latency) = measurement.latency_ms {
            details.push(format!("{latency:.0} мс"));
        }
        if let Some(speed) = measurement.speed_mbps {
            details.push(format!("{speed:.2} Мбит/с"));
        }
        if measurement.reachable == Some(false) {
            details.push("×".to_owned());
        }
        if let Some(checked_at) = &measurement.checked_at {
            timestamps.push(format!("Проверка: {checked_at}"));
        }
        if let Some(speed_checked_at) = &measurement.speed_checked_at {
            timestamps.push(format!("Замер скорости: {speed_checked_at}"));
        }
    }
    let tooltip = (!timestamps.is_empty()).then(|| timestamps.join("\n"));
    (details.join(" · "), tooltip)
}

fn endpoint_items(input: &TrayInput, context: MenuContext) -> Result<Vec<MenuItemView>, TrayError> {
    let enabled = !context.selection_in_progress
        && input
            .connection
            .as_ref()
            .is_some_and(ConnectionMode::is_active);
    let mut items = Vec::new();
    for (title, selection) in [
        ("Auto Ping", EndpointSelection::AutoPing),
        ("Auto Speed", EndpointSelection::AutoSpeed),
        ("Авто", EndpointSelection::AutoBalanced),
    ] {
        let checked = matches!(
            (&selection, input.endpoint.selected.as_deref()),
            (EndpointSelection::AutoPing, Some("auto"))
                | (EndpointSelection::AutoSpeed, Some("auto-maxspeed"))
                | (EndpointSelection::AutoBalanced, Some("auto-balanced"))
        );
        let mut item = MenuItemView::command(title, TrayAction::SelectEndpoint(selection));
        item.enabled = enabled;
        item.checked = checked;
        items.push(item);
    }
    for endpoint in endpoint_order(&input.endpoint)? {
        let (title, tooltip) = endpoint_title(
            &endpoint,
            &input.endpoint,
            input.measurements.get(&endpoint),
        );
        let mut item = MenuItemView::command(
            title,
            TrayAction::SelectEndpoint(EndpointSelection::Manual(endpoint.clone())),
        );
        item.enabled = enabled;
        item.checked = input.endpoint.selected.as_deref() == Some(endpoint.as_str());
        item.tooltip = tooltip;
        items.push(item);
    }
    Ok(items)
}

fn host_items() -> MenuItemView {
    let command = |title: &str, action| MenuItemView::command(title, TrayAction::Host(action));
    MenuItemView::submenu(
        "Хосты…",
        vec![
            command("Все кастомные — включить", HostAction::EnableAllCustom),
            command("Все кастомные — выключить", HostAction::DisableAllCustom),
            MenuItemView::status("────────"),
            command("ChatGPT / OpenAI — включить", HostAction::EnableOpenAi),
            command("ChatGPT / OpenAI — выключить", HostAction::DisableOpenAi),
            command("Proton — включить", HostAction::EnableProton),
            command("Proton — выключить", HostAction::DisableProton),
            command("Claude / Anthropic — включить", HostAction::EnableClaude),
            command("Claude / Anthropic — выключить", HostAction::DisableClaude),
            MenuItemView::status("────────"),
            command("Синхронизировать CDN", HostAction::SyncManaged),
            command("SNI Edge: vpn2", HostAction::SelectEdge("vpn2".to_owned())),
            command("SNI Edge: vusa", HostAction::SelectEdge("vusa".to_owned())),
            command(
                "SNI Edge: Финляндия",
                HostAction::SelectEdge("fin".to_owned()),
            ),
        ],
    )
}

/// Build the complete render-neutral tray model from one status snapshot.
pub fn build_tray_view(input: &TrayInput, context: MenuContext) -> Result<TrayView, TrayError> {
    for (endpoint, measurement) in &input.measurements {
        validate_measurement(endpoint, measurement)?;
    }
    let connection = input.connection.clone().unwrap_or(ConnectionMode::Unknown);
    let profile = input.profile.normalized();
    let primary_endpoint = input.endpoint.primary.clone().unwrap_or_else(|| {
        if connection == ConnectionMode::Off {
            "выключен".to_owned()
        } else {
            "пока не определён".to_owned()
        }
    });
    let status = TrayStatusView {
        connection_label: connection.label(),
        state_label: format!("Подключение: {}", connection.label()),
        tooltip: format!("{} · {}", connection.label(), primary_endpoint),
        icon: connection.icon_mode(),
        active_path: ActivePathView {
            primary: input.endpoint.primary.clone(),
            routes: input.endpoint.routes.clone(),
        },
        profile_label: profile.label(),
        connection,
        profile,
        primary_endpoint: primary_endpoint.clone(),
    };

    let mut profile_items = Vec::new();
    for profile in [
        RoutingProfile::Smart,
        RoutingProfile::All,
        RoutingProfile::ExceptRu,
        RoutingProfile::Custom,
    ] {
        let mut item =
            MenuItemView::command(profile.label(), TrayAction::SelectProfile(profile.clone()));
        item.enabled = !context.selection_in_progress;
        item.checked = status.profile == profile;
        profile_items.push(item);
    }

    let mut connection_items = Vec::new();
    for mode in [
        ConnectionMode::Off,
        ConnectionMode::Http,
        ConnectionMode::Socks,
        ConnectionMode::Vpn,
        ConnectionMode::SmartDns,
        ConnectionMode::Local,
    ] {
        let mut item =
            MenuItemView::command(mode.label(), TrayAction::SelectConnection(mode.clone()));
        item.checked = status.connection == mode;
        item.enabled = if mode == ConnectionMode::Off {
            !context.selection_in_progress
                || (context.selecting_profile && !context.stopping_connection)
        } else {
            !context.selection_in_progress
        };
        connection_items.push(item);
    }

    let cli_title = match &input.cli_update {
        None => "Bez CLI: статус недоступен".to_owned(),
        Some(update) if update.state == "updating" => update
            .latest_version
            .as_ref()
            .map(|version| format!("Обновляется Bez CLI до v{version}…"))
            .unwrap_or_else(|| "Bez CLI: обновление…".to_owned()),
        Some(update) if update.update_available => update
            .latest_version
            .as_ref()
            .map(|version| format!("Обновление Bez CLI до v{version} доступно"))
            .unwrap_or_else(|| format!("Bez CLI · v{}", update.current_version)),
        Some(update) => format!("Bez CLI · v{}", update.current_version),
    };
    let auto_update_enabled = input
        .cli_update
        .as_ref()
        .is_some_and(|update| update.auto_update_enabled);
    let mut auto_update = MenuItemView::command(
        format!(
            "Автообновление CLI: {}",
            if auto_update_enabled {
                "включено"
            } else {
                "выключено"
            }
        ),
        TrayAction::ToggleAutoUpdate,
    );
    auto_update.checked = auto_update_enabled;

    let network_title = input
        .network
        .clone()
        .unwrap_or_else(|| "Сеть: неизвестно".to_owned());
    let hosts_title = input
        .hosts
        .as_ref()
        .map(|hosts| hosts.summary.clone())
        .unwrap_or_else(|| "Хосты: статус недоступен".to_owned());
    let endpoint_title = format!("Основной endpoint: {}", primary_endpoint);
    let profile_title = format!(
        "Маршрутизация: {}{}",
        status.profile_label,
        if status.connection == ConnectionMode::Off {
            " (сохранена)"
        } else {
            ""
        }
    );
    let mut menu = vec![
        MenuItemView::command(status.state_label.clone(), TrayAction::Refresh),
        MenuItemView::status(network_title),
        MenuItemView::command(cli_title, TrayAction::OpenWeb),
        auto_update,
        MenuItemView::status("────────"),
        MenuItemView::submenu(profile_title, profile_items),
        MenuItemView::status(endpoint_title),
        MenuItemView::status("Режим подключения"),
        MenuItemView::submenu(
            format!(
                "Endpoints{}",
                input
                    .endpoint
                    .primary
                    .as_ref()
                    .map(|endpoint| format!(" · {endpoint}"))
                    .unwrap_or_default()
            ),
            endpoint_items(input, context)?,
        ),
        MenuItemView::status(hosts_title),
        host_items(),
        MenuItemView::status("────────"),
        MenuItemView::command("Открыть Bez", TrayAction::OpenWeb),
        MenuItemView::command("Выйти из меню", TrayAction::Quit),
    ];
    let connection_insert_at = 8;
    menu.splice(connection_insert_at..connection_insert_at, connection_items);
    if let Some(update) = &input.cli_update {
        if let Some(error) = &update.error {
            if let Some(item) = menu.get_mut(2) {
                item.tooltip = Some(error.clone());
            }
        }
    }
    Ok(TrayView { status, menu })
}

/// Convert an endpoint menu action into the old CLI's typed selection.
pub fn endpoint_selection(
    mode: &str,
    endpoint: Option<&str>,
) -> Result<EndpointSelection, TrayError> {
    match mode {
        "auto" => Ok(EndpointSelection::AutoPing),
        "auto-maxspeed" => Ok(EndpointSelection::AutoSpeed),
        "auto-balanced" => Ok(EndpointSelection::AutoBalanced),
        "manual" => endpoint
            .filter(|value| !value.trim().is_empty())
            .map(|value| EndpointSelection::Manual(value.to_owned()))
            .ok_or(TrayError::EmptyField("endpoint")),
        _ => Err(TrayError::InvalidValue {
            field: "endpoint selection mode",
            value: mode.to_owned(),
        }),
    }
}

/// The already-expanded shared desktop menu. Native renderers do not invent
/// product actions or run shell commands; the local API validates each payload.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DesktopMenuNode {
    pub id: String,
    pub kind: String,
    pub label: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub checked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub children: Vec<DesktopMenuNode>,
}

/// Only renderable fields cross into the tray. In particular CSRF tokens from
/// the desktop state are never retained in the render model or its receipt.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct DesktopTrayRouting {
    #[serde(default)]
    pub mode: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DesktopTraySnapshot {
    pub schema: String,
    pub contract_version: u32,
    pub client_version: String,
    pub connection: String,
    #[serde(default)]
    pub routing: DesktopTrayRouting,
    pub status_label: String,
    pub connection_status: String,
    pub menu: Vec<DesktopMenuNode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tray_status: Option<DesktopTrayStatus>,
    /// The connection change in progress, if the server reports one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transition: Option<TrayTransition>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrayTransition {
    pub stage: crate::ui::transition::Stage,
    #[serde(default)]
    pub active: bool,
}

impl DesktopTraySnapshot {
    pub fn transition_active(&self) -> bool {
        self.transition.as_ref().is_some_and(|value| value.active)
    }

    pub fn from_value(value: serde_json::Value) -> Result<Self, String> {
        let state: Self = serde_json::from_value(value)
            .map_err(|error| format!("Некорректное состояние Bez: {error}"))?;
        if state.schema != "bez.desktop.state.v1" || state.contract_version != 1 {
            return Err("Версия API Bez не поддерживается".into());
        }
        for field in [
            &state.client_version,
            &state.connection,
            &state.status_label,
            &state.connection_status,
        ] {
            if field.len() > 2048 || field.chars().any(char::is_control) {
                return Err("Некорректная подпись состояния Bez".into());
            }
        }
        if state
            .routing
            .mode
            .as_ref()
            .is_some_and(|mode| mode.len() > 2048 || mode.chars().any(char::is_control))
        {
            return Err("Некорректный профиль маршрутизации Bez".into());
        }
        let mut budget = 1024;
        let mut ids = std::collections::BTreeSet::new();
        for node in &state.menu {
            validate_desktop_node(node, 0, &mut budget, &mut ids)?;
        }
        if let Some(status) = &state.tray_status {
            status.validate()?;
        }
        Ok(state)
    }

    /// Keep connection state visible even while the menu is closed.
    pub fn button_title(&self) -> &'static str {
        use crate::ui::transition::Stage;
        let staged = self
            .transition
            .as_ref()
            .filter(|value| value.active || value.stage == Stage::Failed)
            .map(|value| value.stage);
        if let Some(stage) = staged {
            return match stage {
                Stage::Disconnecting => "Bez · Отключение…",
                Stage::Switching => "Bez · Переключение…",
                Stage::Connecting => "Bez · Подключение…",
                Stage::Verifying => "Bez · Проверка…",
                Stage::Ready => "Bez · Готово",
                Stage::Failed => "Bez · !",
            };
        }
        match self.connection.as_str() {
            "off" => "Bez · Off",
            "local" => "Bez · Local",
            "global" | "http" | "socks" => "Bez · Global",
            "vpn" => "Bez · VPN",
            "smart-dns" => "Bez · DNS",
            _ => "Bez · ?",
        }
    }
}

fn validate_desktop_node(
    node: &DesktopMenuNode,
    depth: usize,
    budget: &mut usize,
    ids: &mut std::collections::BTreeSet<String>,
) -> Result<(), String> {
    if depth > 8 || *budget == 0 {
        return Err("Меню Bez превышает допустимый размер".into());
    }
    *budget -= 1;
    if node.id.is_empty()
        || node.id.len() > 512
        || node.label.len() > 2048
        || node.id.chars().any(char::is_control)
        || node.label.chars().any(char::is_control)
        || !ids.insert(node.id.clone())
    {
        return Err("Некорректный элемент меню Bez".into());
    }
    if !matches!(
        node.kind.as_str(),
        "status" | "action" | "submenu" | "separator"
    ) || (node.kind != "submenu" && !node.children.is_empty())
        || (node.kind != "action" && (node.payload.is_some() || node.local.is_some()))
        || (node.payload.is_some() && node.local.is_some())
    {
        return Err("Некорректное действие меню Bez".into());
    }
    if let Some(local) = &node.local {
        if !matches!(local.as_str(), "open" | "quit" | "refresh") {
            return Err("Неподдерживаемое локальное действие меню".into());
        }
    }
    if let Some(payload) = &node.payload {
        let Some(object) = payload.as_object() else {
            return Err("Некорректное действие API".into());
        };
        if object.keys().any(|key| {
            !matches!(
                key.as_str(),
                "action" | "value" | "enabled" | "transport" | "confirmation"
            )
        }) || !object
            .get("action")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|action| {
                !action.is_empty() && action.len() <= 64 && !action.chars().any(char::is_control)
            })
            || payload.to_string().len() > 8192
        {
            return Err("Некорректное действие API".into());
        }
    }
    for child in &node.children {
        validate_desktop_node(child, depth + 1, budget, ids)?;
    }
    Ok(())
}

#[cfg(test)]
mod desktop_wire_tests {
    use super::*;
    use serde_json::json;

    fn snapshot() -> serde_json::Value {
        json!({
            "schema": "bez.desktop.state.v1",
            "contractVersion": 1,
            "clientVersion": "1.3.3",
            "connection": "local",
            "statusLabel": "Bez: подключено",
            "connectionStatus": "Local · proxy только для приложений",
            "menu": [
                {"id":"status","kind":"status","label":"Bez: подключено","enabled":false,"checked":false},
                {"id":"connection","kind":"submenu","label":"Подключение","enabled":true,"checked":false,"children":[
                    {"id":"connection:off","kind":"action","label":"Выключено","enabled":true,"checked":false,"payload":{"action":"connection","value":"off"}},
                    {"id":"connection:local","kind":"action","label":"Локальный proxy","enabled":true,"checked":true,"payload":{"action":"connection","value":"local"}}
                ]},
                {"id":"open","kind":"action","label":"Открыть Bez","enabled":true,"checked":false,"local":"open"},
                {"id":"quit","kind":"action","label":"Закрыть трей","enabled":true,"checked":false,"local":"quit"}
            ],
            "csrfToken": "DEMO-abcdefghijklmnopqrstuvwxyzABCDEFGHIJKL"
        })
    }

    #[test]
    fn desktop_tray_uses_shared_menu_and_strips_session_secrets() {
        let state = DesktopTraySnapshot::from_value(snapshot()).unwrap();
        assert_eq!(state.button_title(), "Bez · Local");
        assert!(state.menu[1].children[1].checked);
        assert_eq!(
            state.menu[1].children[0].payload.as_ref().unwrap()["value"],
            "off"
        );
        assert!(!serde_json::to_string(&state)
            .unwrap()
            .contains("never-render"));
    }

    #[test]
    fn desktop_tray_unknown_and_off_have_distinct_visible_titles() {
        let mut input = snapshot();
        input["connection"] = json!("off");
        assert_eq!(
            DesktopTraySnapshot::from_value(input.clone())
                .unwrap()
                .button_title(),
            "Bez · Off"
        );
        input["connection"] = json!("unknown");
        assert_eq!(
            DesktopTraySnapshot::from_value(input)
                .unwrap()
                .button_title(),
            "Bez · ?"
        );
    }

    #[test]
    fn desktop_tray_rejects_non_contract_or_executable_local_nodes() {
        let mut input = snapshot();
        input["schema"] = json!("other");
        assert!(DesktopTraySnapshot::from_value(input).is_err());
        let mut input = snapshot();
        input["menu"][2]["local"] = json!("/bin/sh");
        assert!(DesktopTraySnapshot::from_value(input).is_err());
        let mut input = snapshot();
        input["menu"][0]["label"] = json!("bad\0label");
        assert!(DesktopTraySnapshot::from_value(input).is_err());
    }

    #[test]
    fn desktop_tray_rejects_unbounded_or_ambiguous_menu_nodes() {
        let mut input = snapshot();
        input["menu"][2]["payload"] = json!({"action":"off"});
        assert!(DesktopTraySnapshot::from_value(input).is_err());
        let mut input = snapshot();
        input["menu"] = json!(vec![input["menu"][0].clone(); 1025]);
        assert!(DesktopTraySnapshot::from_value(input).is_err());
    }
}

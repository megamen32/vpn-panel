//! Pure view model for the BezVPN macOS menu-bar tray.
//!
//! The legacy tray fetched status and executed CLI commands itself.  This
//! module keeps the visible labels, ordering, and command vocabulary while
//! accepting snapshots from an adapter and returning render-neutral menu
//! data.  It deliberately has no process, filesystem, network, or macOS API
//! dependency.

use serde::{de, Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;

mod compact;
pub mod icon;
mod protection;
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
    #[serde(skip)]
    protection: Vec<protection::Group>,
    #[serde(skip)]
    lan_discovery: Option<(u64, bool)>,
    /// The router carries the VPN for some sites of this computer.
    #[serde(skip)]
    router_carries: bool,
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
        let protection = protection::groups(&value);
        let marker = &value["autoHeal"]["state"]["lanDiscovery"];
        let lan_discovery = ["key", "path"]
            .iter()
            .all(|field| {
                marker[*field].as_str().is_some_and(|v| {
                    !v.is_empty() && v != "unknown" && value["network"][*field] == v
                })
            })
            .then(|| marker["at"].as_u64().zip(marker["verified"].as_bool()))
            .flatten();
        let router_carries = value["autoHeal"]["state"]["homeGateway"]["groups"]
            .as_object()
            .is_some_and(|rows| rows.values().any(|row| row["carrier"] == "router"));
        let state: Self = serde_json::from_value(value)
            .map_err(|error| format!("Некорректное состояние BezVPN: {error}"))?;
        if state.schema != "bez.desktop.state.v1" || state.contract_version != 1 {
            return Err("Версия API BezVPN не поддерживается".into());
        }
        for field in [
            &state.client_version,
            &state.connection,
            &state.status_label,
            &state.connection_status,
        ] {
            if field.len() > 2048 || field.chars().any(char::is_control) {
                return Err("Некорректная подпись состояния BezVPN".into());
            }
        }
        if state
            .routing
            .mode
            .as_ref()
            .is_some_and(|mode| mode.len() > 2048 || mode.chars().any(char::is_control))
        {
            return Err("Некорректный профиль маршрутизации BezVPN".into());
        }
        let mut budget = 1024;
        let mut ids = std::collections::BTreeSet::new();
        for node in &state.menu {
            validate_desktop_node(node, 0, &mut budget, &mut ids)?;
        }
        if let Some(status) = &state.tray_status {
            status.validate()?;
        }
        Ok(Self {
            protection,
            lan_discovery,
            router_carries,
            ..state
        })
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
                Stage::Disconnecting => "BezVPN · Отключение…",
                Stage::Switching => "BezVPN · Переключение…",
                Stage::Connecting => "BezVPN · Подключение…",
                Stage::Verifying => "BezVPN · Проверка…",
                Stage::Ready => "BezVPN · Готово",
                Stage::Failed => "BezVPN · !",
            };
        }
        match self.connection.as_str() {
            "off" => "BezVPN · Off",
            "local" => "BezVPN · Local",
            "global" | "http" | "socks" => "BezVPN · Global",
            "vpn" => "BezVPN · VPN",
            "smart-dns" => "BezVPN · DNS",
            _ => "BezVPN · ?",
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
        return Err("Меню BezVPN превышает допустимый размер".into());
    }
    *budget -= 1;
    if node.id.is_empty()
        || node.id.len() > 512
        || node.label.len() > 2048
        || node.id.chars().any(char::is_control)
        || node.label.chars().any(char::is_control)
        || !ids.insert(node.id.clone())
    {
        return Err("Некорректный элемент меню BezVPN".into());
    }
    if !matches!(
        node.kind.as_str(),
        "status" | "action" | "submenu" | "separator"
    ) || (node.kind != "submenu" && !node.children.is_empty())
        || (node.kind != "action" && (node.payload.is_some() || node.local.is_some()))
        || (node.payload.is_some() && node.local.is_some())
    {
        return Err("Некорректное действие меню BezVPN".into());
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
            "statusLabel": "BezVPN: подключено",
            "connectionStatus": "Local · proxy только для приложений",
            "menu": [
                {"id":"status","kind":"status","label":"BezVPN: подключено","enabled":false,"checked":false},
                {"id":"connection","kind":"submenu","label":"Подключение","enabled":true,"checked":false,"children":[
                    {"id":"connection:off","kind":"action","label":"Выключено","enabled":true,"checked":false,"payload":{"action":"connection","value":"off"}},
                    {"id":"connection:local","kind":"action","label":"Локальный proxy","enabled":true,"checked":true,"payload":{"action":"connection","value":"local"}}
                ]},
                {"id":"open","kind":"action","label":"Открыть BezVPN","enabled":true,"checked":false,"local":"open"},
                {"id":"quit","kind":"action","label":"Закрыть трей","enabled":true,"checked":false,"local":"quit"}
            ],
            "csrfToken": "DEMO-abcdefghijklmnopqrstuvwxyzABCDEFGHIJKL"
        })
    }

    #[test]
    fn desktop_tray_uses_shared_menu_and_strips_session_secrets() {
        let state = DesktopTraySnapshot::from_value(snapshot()).unwrap();
        assert_eq!(state.button_title(), "BezVPN · Local");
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
            "BezVPN · Off"
        );
        input["connection"] = json!("unknown");
        assert_eq!(
            DesktopTraySnapshot::from_value(input)
                .unwrap()
                .button_title(),
            "BezVPN · ?"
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

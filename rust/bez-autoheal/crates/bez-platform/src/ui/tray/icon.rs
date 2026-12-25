//! Pure two-axis macOS icon plan. No routing or connection settings are changed.
//! The left sign is the tombstone of the application icon: empty when BezVPN is
//! off, half filled for smart routing, filled when all traffic goes through it.
use super::DesktopTraySnapshot;
use serde::Serialize;

pub const IMAGE_WIDTH: u8 = 30;
pub const IMAGE_HEIGHT: u8 = 18;

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub enum RoutingPolicy {
    Smart,
    Full,
    Other(String),
    Unknown,
}

impl RoutingPolicy {
    pub fn from_mode(mode: Option<&str>) -> Self {
        match mode {
            Some("smart") => Self::Smart,
            Some("all" | "full") => Self::Full,
            None | Some("" | "unknown") => Self::Unknown,
            Some(value) => Self::Other(value.to_owned()),
        }
    }

    fn label(&self) -> String {
        match self {
            Self::Smart => "Умная".into(),
            Self::Full => "Полная".into(),
            Self::Other(value) if matches!(value.as_str(), "ru" | "except-ru") => {
                "Кроме РФ (другой профиль)".into()
            }
            Self::Other(value) if value == "custom" => "Мои правила (другой профиль)".into(),
            Self::Other(value) => format!("Другой профиль: {value}"),
            Self::Unknown => "неизвестно".into(),
        }
    }

    fn symbol(&self) -> &'static str {
        match self {
            Self::Smart => "bez.grave.half",
            Self::Full => "bez.grave.fill",
            Self::Other(_) | Self::Unknown => "questionmark.circle",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub enum ConnectionType {
    SmartDns,
    Vpn,
    Proxy,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub enum ObservedConnection {
    Off,
    Type(ConnectionType),
}

impl ObservedConnection {
    pub fn from_connection(connection: Option<&str>) -> Self {
        match connection {
            Some("off") => Self::Off,
            Some("smart-dns") => Self::Type(ConnectionType::SmartDns),
            Some("vpn") => Self::Type(ConnectionType::Vpn),
            Some("local" | "global" | "http" | "socks") => Self::Type(ConnectionType::Proxy),
            _ => Self::Type(ConnectionType::Unknown),
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Off => "выключено",
            Self::Type(ConnectionType::SmartDns) => "Smart DNS",
            Self::Type(ConnectionType::Vpn) => "VPN",
            Self::Type(ConnectionType::Proxy) => "Прокси",
            Self::Type(ConnectionType::Unknown) => "неизвестно",
        }
    }

    fn symbol(self) -> &'static str {
        match self {
            Self::Off => "bez.grave",
            Self::Type(ConnectionType::SmartDns) => "network",
            Self::Type(ConnectionType::Vpn) => "shield",
            Self::Type(ConnectionType::Proxy) => "arrow.left.arrow.right",
            Self::Type(ConnectionType::Unknown) => "questionmark.circle",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct IconState {
    pub routing: RoutingPolicy,
    pub connection: ObservedConnection,
    pub busy: bool,
    pub observation_available: bool,
}

impl IconState {
    pub fn observe(snapshot: Option<&DesktopTraySnapshot>, busy: bool, api_error: bool) -> Self {
        // Stale data must not appear to be a fresh observation of either axis.
        let current = snapshot.filter(|_| !api_error);
        Self {
            routing: RoutingPolicy::from_mode(
                current.and_then(|state| state.routing.mode.as_deref()),
            ),
            connection: ObservedConnection::from_connection(
                current.map(|state| state.connection.as_str()),
            ),
            busy,
            observation_available: current.is_some(),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct TemplateGlyph {
    pub symbol: &'static str,
    pub x: u8,
    pub y: u8,
    pub width: u8,
    pub height: u8,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct IconPlan {
    pub width: u8,
    pub height: u8,
    pub glyphs: Vec<TemplateGlyph>,
    pub routing_label: String,
    pub connection_label: String,
    pub accessibility_label: String,
    pub tooltip: String,
}

pub fn icon_plan(state: &IconState) -> IconPlan {
    let routing_label = format!("Маршрутизация: {}", state.routing.label());
    let connection_label = format!("Подключение: {}", state.connection.label());
    let glyphs = if state.connection == ObservedConnection::Off {
        // Off is one empty tombstone; there is no invented remembered type.
        vec![TemplateGlyph {
            symbol: "bez.grave",
            x: 6,
            y: 0,
            width: 18,
            height: 18,
        }]
    } else {
        vec![
            TemplateGlyph {
                symbol: state.routing.symbol(),
                x: 0,
                y: 2,
                width: 14,
                height: 14,
            },
            TemplateGlyph {
                symbol: state.connection.symbol(),
                x: 16,
                y: 2,
                width: 14,
                height: 14,
            },
        ]
    };
    let accessibility_label = format!("BezVPN. {routing_label}. {connection_label}");
    let mut tooltip = format!("BezVPN\n{routing_label}\n{connection_label}");
    if !state.observation_available {
        tooltip.push_str("\nТекущее состояние недоступно");
    }
    if state.busy {
        // A check, update or profile action is not evidence of connecting.
        tooltip.push_str("\nВыполняется действие");
    }
    IconPlan {
        width: IMAGE_WIDTH,
        height: IMAGE_HEIGHT,
        glyphs,
        routing_label,
        connection_label,
        accessibility_label,
        tooltip,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn snapshot(routing: Option<&str>, connection: &str) -> DesktopTraySnapshot {
        DesktopTraySnapshot::from_value(json!({
            "schema":"bez.desktop.state.v1", "contractVersion":1, "clientVersion":"1.4.1",
            "connection":connection, "routing":{"mode":routing}, "statusLabel":"Observed",
            "connectionStatus":"Observed connection", "menu":[]
        }))
        .unwrap()
    }

    #[test]
    fn all_six_combinations_keep_both_axes_independent() {
        for (routing, left) in [("smart", "bez.grave.half"), ("full", "bez.grave.fill")] {
            for (connection, right) in [
                ("smart-dns", "network"),
                ("vpn", "shield"),
                ("local", "arrow.left.arrow.right"),
            ] {
                let snapshot = snapshot(Some(routing), connection);
                let before = snapshot.clone();
                let plan = icon_plan(&IconState::observe(Some(&snapshot), false, false));
                assert_eq!(
                    plan.glyphs
                        .iter()
                        .map(|glyph| glyph.symbol)
                        .collect::<Vec<_>>(),
                    vec![left, right]
                );
                assert_eq!((plan.width, plan.height), (30, 18));
                assert_eq!(
                    snapshot, before,
                    "presentation must not mutate either setting"
                );
            }
        }
    }

    #[test]
    fn global_proxy_aliases_do_not_change_routing() {
        for mode in ["local", "global", "http", "socks"] {
            let snapshot = snapshot(Some("smart"), mode);
            let state = IconState::observe(Some(&snapshot), false, false);
            assert_eq!(state.routing, RoutingPolicy::Smart);
            assert_eq!(
                state.connection,
                ObservedConnection::Type(ConnectionType::Proxy)
            );
        }
        assert_eq!(RoutingPolicy::from_mode(Some("all")), RoutingPolicy::Full);
    }

    #[test]
    fn off_has_one_empty_tombstone_and_no_remembered_type() {
        let snapshot = snapshot(Some("full"), "off");
        let plan = icon_plan(&IconState::observe(Some(&snapshot), false, false));
        assert_eq!(plan.glyphs.len(), 1);
        assert_eq!(plan.glyphs[0].symbol, "bez.grave");
        assert_eq!(plan.connection_label, "Подключение: выключено");
        assert_eq!(plan.routing_label, "Маршрутизация: Полная");
    }

    #[test]
    fn other_and_missing_routes_are_not_relabelled_smart_or_full() {
        for mode in [
            Some("except-ru"),
            Some("custom"),
            Some("future-profile"),
            None,
            Some("unknown"),
        ] {
            let snapshot = snapshot(mode, "local");
            let plan = icon_plan(&IconState::observe(Some(&snapshot), false, false));
            assert_eq!(plan.glyphs[0].symbol, "questionmark.circle");
            assert_eq!(plan.glyphs[1].symbol, "arrow.left.arrow.right");
            assert!(
                !plan.routing_label.ends_with("Умная") && !plan.routing_label.ends_with("Полная")
            );
        }
    }

    #[test]
    fn unknown_connection_preserves_known_routing() {
        let snapshot = snapshot(Some("smart"), "unknown");
        let plan = icon_plan(&IconState::observe(Some(&snapshot), false, false));
        assert_eq!(plan.glyphs[0].symbol, "bez.grave.half");
        assert_eq!(plan.glyphs[1].symbol, "questionmark.circle");
        assert!(plan.connection_label.ends_with("неизвестно"));
    }

    #[test]
    fn busy_does_not_invent_a_connecting_state_or_replace_the_pair() {
        let snapshot = snapshot(Some("full"), "vpn");
        let idle = icon_plan(&IconState::observe(Some(&snapshot), false, false));
        let busy = icon_plan(&IconState::observe(Some(&snapshot), true, false));
        assert_eq!(idle.glyphs, busy.glyphs);
        assert!(busy.tooltip.ends_with("Выполняется действие"));
    }

    #[test]
    fn api_failure_does_not_present_stale_off_or_active_data_as_current() {
        for connection in ["off", "local"] {
            let snapshot = snapshot(Some("smart"), connection);
            let plan = icon_plan(&IconState::observe(Some(&snapshot), false, true));
            assert_eq!(
                plan.glyphs
                    .iter()
                    .map(|glyph| glyph.symbol)
                    .collect::<Vec<_>>(),
                vec!["questionmark.circle", "questionmark.circle"]
            );
            assert!(plan.tooltip.contains("недоступно"));
        }
    }

    #[test]
    fn snapshot_preserves_routing_without_reading_menu_labels() {
        let snapshot = snapshot(Some("full"), "local");
        assert_eq!(snapshot.routing.mode.as_deref(), Some("full"));
        assert_eq!(snapshot.connection, "local");
        assert!(snapshot.menu.is_empty());
        let missing: DesktopTraySnapshot = serde_json::from_value(json!({
            "schema":"bez.desktop.state.v1", "contractVersion":1, "clientVersion":"1.4.1",
            "connection":"local", "statusLabel":"Observed", "connectionStatus":"Observed", "menu":[]
        }))
        .unwrap();
        assert_eq!(missing.routing.mode, None);
        assert!(DesktopTraySnapshot::from_value(json!({
            "schema":"bez.desktop.state.v1", "contractVersion":1, "clientVersion":"1.4.1",
            "connection":"local", "routing":{"mode":"smart\nfull"},
            "statusLabel":"Observed", "connectionStatus":"Observed", "menu":[]
        }))
        .is_err());
    }
}

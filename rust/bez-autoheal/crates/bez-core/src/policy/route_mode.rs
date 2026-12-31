//! What goes through the VPN, as one choice of the person.
//!
//! The mode decides only about sites without a group of their own. How the
//! computer is connected follows from the mode and never limits it.

use bez_domain::except_country::ExceptCountry;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RouteMode {
    /// The rules of the author that this person follows.
    Smart,
    Except(ExceptCountry),
    Full,
    /// The system works without BezVPN; programs with its proxy keep it.
    Proxy,
}

/// The rules to load, and the ways to connect from the best one down. The
/// next one is for when the one before it does not work.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Plan {
    pub profile: Option<&'static str>,
    pub ways: Vec<&'static str>,
}

impl RouteMode {
    pub const ALL: [Self; 6] = [
        Self::Smart,
        Self::Except(ExceptCountry::Russia),
        Self::Except(ExceptCountry::China),
        Self::Except(ExceptCountry::Iran),
        Self::Full,
        Self::Proxy,
    ];

    pub fn parse(value: &str) -> Option<Self> {
        if value == "except" {
            return Some(Self::Except(ExceptCountry::default()));
        }
        Self::ALL.into_iter().find(|mode| mode.id() == value)
    }

    pub const fn id(self) -> &'static str {
        match self {
            Self::Smart => "smart",
            Self::Except(country) => country.mode(),
            Self::Full => "full",
            Self::Proxy => "proxy",
        }
    }

    const fn profile(self) -> Option<&'static str> {
        match self {
            Self::Smart => Some("smart"),
            Self::Except(country) => Some(country.profile()),
            Self::Full => Some("all"),
            Self::Proxy => None,
        }
    }

    fn of_profile(profile: &str) -> Option<Self> {
        match profile {
            "smart" => Some(Self::Smart),
            "all" | "full" => Some(Self::Full),
            _ => ExceptCountry::from_profile(profile).map(Self::Except),
        }
    }
}

/// Whether this way of connecting does what the mode promises. Smart DNS leads
/// only the sites it knows by name, so nothing but Smart fits it.
pub fn carries(mode: RouteMode, connection: &str) -> bool {
    match connection {
        "smart-dns" => mode == RouteMode::Smart,
        "vpn" | "global" | "http" | "socks" => mode != RouteMode::Proxy,
        "local" => mode == RouteMode::Proxy,
        _ => false,
    }
}

/// The system proxy comes last: programs may ignore it.
pub fn ways(mode: RouteMode, available: impl Fn(&str) -> bool) -> Vec<&'static str> {
    if mode == RouteMode::Proxy {
        return vec!["local"];
    }
    ["smart-dns", "vpn", "global"]
        .into_iter()
        .filter(|way| carries(mode, way) && available(way))
        .collect()
}

/// The mode that is really on now.
pub fn observed(profile: &str, connection: &str) -> Option<RouteMode> {
    if matches!(connection, "local" | "off") {
        return Some(RouteMode::Proxy);
    }
    RouteMode::of_profile(profile).filter(|mode| carries(*mode, connection))
}

/// The mode that the rules ask for and the connection, chosen by hand, cannot do.
pub fn limited(profile: &str, connection: &str) -> Option<RouteMode> {
    RouteMode::of_profile(profile)
        .filter(|mode| connection == "smart-dns" && !carries(*mode, connection))
}

/// Nothing to connect when the best way is already on; no plan at all when
/// this computer has no way that carries the mode.
pub fn plan(
    mode: RouteMode,
    profile: &str,
    connected: &str,
    available: impl Fn(&str) -> bool,
) -> Option<Plan> {
    let ways = ways(mode, available);
    let best = *ways.first()?;
    let there = best == connected || best == "global" && matches!(connected, "http" | "socks");
    Some(Plan {
        profile: mode
            .profile()
            .filter(|_| RouteMode::of_profile(profile) != Some(mode)),
        ways: if there { Vec::new() } else { ways },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use RouteMode::*;

    const EXCEPT_RU: RouteMode = Except(ExceptCountry::Russia);

    const CONNECTIONS: [&str; 8] = [
        "off",
        "local",
        "global",
        "http",
        "socks",
        "vpn",
        "smart-dns",
        "unknown",
    ];

    #[test]
    fn every_mode_and_connection_is_decided() {
        let fits = |mode| CONNECTIONS.map(|way| u8::from(carries(mode, way)));
        assert_eq!(fits(Smart), [0, 0, 1, 1, 1, 1, 1, 0]);
        assert_eq!(fits(EXCEPT_RU), [0, 0, 1, 1, 1, 1, 0, 0]);
        assert_eq!(fits(Full), [0, 0, 1, 1, 1, 1, 0, 0]);
        assert_eq!(fits(Proxy), [0, 1, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn the_chosen_way_always_does_what_the_mode_promises() {
        for mode in RouteMode::ALL {
            assert_eq!(RouteMode::parse(mode.id()), Some(mode));
            for missing in ["", "smart-dns", "vpn", "global"] {
                let ways = ways(mode, |way| way != missing);
                assert!(!ways.is_empty() && ways.iter().all(|way| carries(mode, way)));
            }
        }
        assert_eq!(ways(Smart, |_| true), ["smart-dns", "vpn", "global"]);
        assert_eq!(ways(Full, |_| true), ["vpn", "global"]);
        assert_eq!(ways(EXCEPT_RU, |way| way != "vpn"), ["global"]);
        assert_eq!(ways(Proxy, |_| false), ["local"]);
    }

    #[test]
    fn a_plan_holds_only_what_has_to_change() {
        let steps = |mode, profile, connected| {
            let plan = plan(mode, profile, connected, |_| true).unwrap();
            (plan.profile, plan.ways.first().copied())
        };
        assert_eq!(steps(Smart, "smart", "smart-dns"), (None, None));
        assert_eq!(
            steps(Smart, "all", "vpn"),
            (Some("smart"), Some("smart-dns"))
        );
        assert_eq!(steps(Full, "all", "smart-dns"), (None, Some("vpn")));
        assert_eq!(steps(EXCEPT_RU, "all", "vpn"), (Some("ru"), None));
        assert_eq!(RouteMode::parse("except"), Some(EXCEPT_RU));
        assert_eq!(steps(EXCEPT_RU, "except-ru", "vpn"), (None, None));
        assert_eq!(
            steps(Except(ExceptCountry::China), "ru", "vpn"),
            (Some("except-cn"), None)
        );
        assert_eq!(
            steps(Except(ExceptCountry::Iran), "except-cn", "vpn"),
            (Some("except-ir"), None)
        );
        assert_eq!(steps(Proxy, "ru", "vpn"), (None, Some("local")));
        assert_eq!(steps(Proxy, "ru", "off"), (None, Some("local")));
        assert_eq!(
            steps(Smart, "custom", "off"),
            (Some("smart"), Some("smart-dns"))
        );
        let proxied = plan(Full, "full", "socks", |way| way == "global");
        assert_eq!(proxied, Some(Plan::default()));
        assert_eq!(plan(Full, "smart", "off", |_| false), None);
    }

    #[test]
    fn a_mode_is_shown_only_when_the_connection_carries_it() {
        assert_eq!(observed("ru", "vpn"), Some(EXCEPT_RU));
        assert_eq!(observed("all", "local"), Some(Proxy));
        assert_eq!(observed("all", "off"), Some(Proxy));
        assert_eq!(observed("custom", "global"), None);
        assert_eq!(
            (observed("all", "smart-dns"), limited("all", "smart-dns")),
            (None, Some(Full))
        );
        assert_eq!(limited("smart", "smart-dns"), None);
        assert_eq!(limited("all", "off"), None);
    }
}

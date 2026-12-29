//! Who carries the tunnel: Xray, or for a while the sing-box that a version
//! before 1.6 has installed. The systems differ only in the names of the files,
//! in how Xray stays out of its own tunnel, and in who leads packets into it.
// REMOVE_AFTER(2027-06-30): `Earlier`; until then clients of 1.5 update.
use super::{silent, system, Result};
use bez_core::policy::full_tunnel::{self as rules, Request, Stack};
use bez_core::policy::tunnel_xray;
use serde_json::Value;
use std::collections::BTreeSet;
use std::net::IpAddr;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Carrier {
    Xray,
    /// It leads packets into its card by itself.
    Earlier,
}
impl Carrier {
    /// The earlier one works until the client has brought Xray, which it does by
    /// itself and without asking anybody.
    pub(super) fn installed() -> Self {
        let has = |name: &str| system::programs().is_ok_and(|folder| folder.join(name).is_file());
        if !has(system::ENGINE_NAME) && has(system::EARLIER_NAME) {
            Self::Earlier
        } else {
            Self::Xray
        }
    }
    pub(super) fn program(self) -> &'static str {
        match self {
            Self::Xray => system::ENGINE_NAME,
            Self::Earlier => system::EARLIER_NAME,
        }
    }
    /// `way` is the name of the card with the internet, where Xray has to know it.
    pub(super) fn settings(
        self,
        request: &Request,
        stack: Stack,
        resolvers: &BTreeSet<IpAddr>,
        way: Option<&str>,
    ) -> Value {
        let ipv6 = system::ipv6();
        match self {
            Self::Xray => {
                let name = request
                    .servers
                    .iter()
                    .find(|server| server.parse::<IpAddr>().is_err());
                let silent = silent::silent(resolvers, name.map_or("local", String::as_str));
                tunnel_xray::config(request, ipv6, resolvers, &silent, system::place_of(way))
            }
            Self::Earlier => rules::tunnel(request, ipv6, stack, system::PLACE, resolvers),
        }
    }
    /// Xray has a way of its own through every firewall.
    pub(super) fn has_two_stacks(self) -> bool {
        self == Self::Earlier
    }
    /// Xray asks for the names of the servers past the tunnel, so past the system.
    pub(super) fn needs_resolvers(self) -> bool {
        self == Self::Xray
    }
    pub(super) fn lead_in(self, request: &Request, resolvers: &BTreeSet<IpAddr>) -> Result<()> {
        match self {
            Self::Xray => system::lead_in(request, resolvers),
            Self::Earlier => Ok(()),
        }
    }
    pub(super) fn lead_out(self) {
        if self == Self::Xray {
            system::lead_out();
        }
    }
}

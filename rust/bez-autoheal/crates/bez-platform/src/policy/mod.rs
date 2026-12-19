//! Pure policy and route planning modules.

pub mod egress;
pub mod exit_country;
pub mod hosts;
pub mod routing;
pub mod site_rules;
pub mod smart_dns;
pub mod system_route;
pub mod windows_full_tun;
pub mod windows_smart_dns_worker;

pub use exit_country::{AiCountry, ExitCountry, ExitCountrySettings};
pub use hosts::{HostsEdge as PolicyHostsEdge, HostsInput, HostsPlan as PolicyHostsPlan};
pub use routing::{RoutingCondition, RoutingMatch, RoutingRule, RoutingTarget};
pub use site_rules::{SiteAction, SiteMode, SitePolicy, SiteRoute};
pub use smart_dns::{
    DefaultRoute, DnsScope, ResolvedRoute, RuleMatch, SmartDnsMode, SmartDnsPolicy,
    SmartDnsRoutePlan,
};

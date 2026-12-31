//! Pure policy and route planning modules.

pub mod android_tunnel;
pub mod browser_extension;
pub mod choice_status;
pub mod connection_check;
pub mod connection_history;
pub mod connection_pulse;
pub mod direct_watch;
pub mod doors;
pub mod egress;
pub mod exit_country;
pub mod first_choice;
pub mod follow;
pub mod full_tunnel;
pub mod group_exit;
pub mod home_gateway;
pub mod hosts;
pub mod improvement;
pub mod join_link;
pub mod log_limits;
pub mod mac_proxy;
pub mod main_status;
pub mod own_entrances;
pub mod ready_settings;
pub mod release;
pub mod route_mode;
pub mod routing;
pub mod search_path;
pub mod server_name;
pub mod shared_policy;
pub mod site_choice;
pub mod site_rules;
pub mod smart_dns;
pub mod support_report;
pub mod system_route;
pub mod tunnel_card;
pub mod tunnel_routes;
pub mod tunnel_xray;

pub use exit_country::{AiCountry, ExitCountry, ExitCountrySettings};
pub use hosts::{HostsEdge as PolicyHostsEdge, HostsInput, HostsPlan as PolicyHostsPlan};
pub use routing::{RoutingCondition, RoutingMatch, RoutingRule, RoutingTarget};
pub use site_rules::{SiteMode, SitePolicy, SiteRoute};
pub use smart_dns::{
    DefaultRoute, DnsScope, ResolvedRoute, RuleMatch, SmartDnsMode, SmartDnsPolicy,
    SmartDnsRoutePlan,
};
pub mod windows_native_worker;

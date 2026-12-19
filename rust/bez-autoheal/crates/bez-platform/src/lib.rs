#[cfg(all(
    feature = "fresh-updater-disposable-test",
    any(not(windows), not(debug_assertions))
))]
compile_error!("fresh updater acceptance builds are Windows debug fixtures only");

pub mod adapters;
pub mod diagnostics;
pub mod line_state;
pub mod model;
pub mod persistence;
pub mod policy;
pub mod protocol;
pub mod runtime_update;
pub mod ui;

pub use diagnostics::connection;
pub use model::{config, endpoints, history, network, tunnels};
pub use policy::{exit_country, hosts as policy_hosts, routing, site_rules, smart_dns};
pub use protocol::api;
pub use ui::{dashboard, tray};

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const CHATGPT_HAR_DOMAINS: &[&str] = &[
    "cdn.auth0.com",
    "cdn.platform.openai.com",
    "chatgpt.com",
    "codex-cloud-backend.chatgpt.com",
    "ws.chatgpt.com",
];

pub const OPENAI_SNI_DOMAINS: &[&str] = &[
    "openai.com",
    "www.openai.com",
    "chatgpt.com",
    "www.chatgpt.com",
    "api.openai.com",
    "auth.openai.com",
    "platform.openai.com",
    "status.openai.com",
    "help.openai.com",
    "cdn.auth0.com",
    "cdn.platform.openai.com",
    "codex-cloud-backend.chatgpt.com",
    "ws.chatgpt.com",
    "claude.ai",
    "www.claude.ai",
    "claude.com",
    "anthropic.com",
    "www.anthropic.com",
    "console.anthropic.com",
    "platform.claude.com",
    "api.anthropic.com",
    "statsig.anthropic.com",
    "s-cdn.anthropic.com",
    "assets-proxy.anthropic.com",
    "a.claude.ai",
    "status.anthropic.com",
];

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Edge {
    Vpn2,
    Vusa,
    Fin,
}

impl Edge {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Vpn2 => "vpn2",
            Self::Vusa => "vusa",
            Self::Fin => "fin",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HostsRecord {
    pub address: String,
    pub domain: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HostsPlan {
    pub edge: Edge,
    pub records: Vec<HostsRecord>,
}

pub fn hosts_plan(edge: Edge, address: &str) -> HostsPlan {
    let mut domains = BTreeSet::new();
    domains.extend(OPENAI_SNI_DOMAINS.iter().copied());
    HostsPlan {
        edge,
        records: domains
            .into_iter()
            .map(|domain| HostsRecord {
                address: address.to_owned(),
                domain: domain.to_owned(),
            })
            .collect(),
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
pub enum MatchKind {
    Exact,
    Suffix,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SmartRule {
    pub domain: String,
    pub match_kind: MatchKind,
    pub through: String,
}

pub fn smart_rules() -> Vec<SmartRule> {
    let mut rules = BTreeSet::new();
    rules.insert(("cdn.auth0.com", MatchKind::Exact));
    rules.insert(("openai.com", MatchKind::Suffix));
    rules.insert(("chatgpt.com", MatchKind::Suffix));
    rules
        .into_iter()
        .map(|(domain, match_kind)| SmartRule {
            domain: domain.to_owned(),
            match_kind,
            through: "vpn2".to_owned(),
        })
        .collect()
}

pub fn smart_route_for(host: &str) -> Option<&'static str> {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host == "cdn.auth0.com" || host == "openai.com" || host.ends_with(".openai.com") {
        return Some("vpn2");
    }
    if host == "chatgpt.com" || host.ends_with(".chatgpt.com") {
        return Some("vpn2");
    }
    None
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum RouteScope {
    InternalDns,
    ExternalDns,
    Vpn,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RouteDecision {
    pub host: String,
    pub scope: RouteScope,
    pub through: String,
    pub matched: Option<String>,
}

pub fn route_decision(host: &str, scope: RouteScope) -> RouteDecision {
    let normalized = host.trim_end_matches('.').to_ascii_lowercase();
    let matched = if normalized == "cdn.auth0.com" {
        Some("cdn.auth0.com".to_owned())
    } else if normalized == "openai.com" || normalized.ends_with(".openai.com") {
        Some("openai.com".to_owned())
    } else if normalized == "chatgpt.com" || normalized.ends_with(".chatgpt.com") {
        Some("chatgpt.com".to_owned())
    } else {
        None
    };
    RouteDecision {
        host: normalized,
        scope,
        through: if matched.is_some() {
            "vpn2".to_owned()
        } else {
            "direct".to_owned()
        },
        matched,
    }
}

pub fn all_scopes_route(host: &str) -> [RouteDecision; 3] {
    [
        route_decision(host, RouteScope::InternalDns),
        route_decision(host, RouteScope::ExternalDns),
        route_decision(host, RouteScope::Vpn),
    ]
}

pub fn managed_domains_match() -> bool {
    CHATGPT_HAR_DOMAINS
        .iter()
        .all(|domain| smart_route_for(domain).is_some())
}

pub fn render_hosts_block(plan: &HostsPlan, begin: &str, end: &str) -> String {
    let mut lines = vec![
        begin.to_owned(),
        format!("# OpenAI/Claude via {} Xray SNI edge", plan.edge.as_str()),
    ];
    lines.extend(
        plan.records
            .iter()
            .map(|record| format!("{}\t{}", record.address, record.domain)),
    );
    lines.push("# IPv4-mapped IPv6 follows selected SNI edge".to_owned());
    lines.extend(
        plan.records
            .iter()
            .map(|record| format!("::ffff:{}\t{}", record.address, record.domain)),
    );
    lines.push(end.to_owned());
    format!("{}\n", lines.join("\n"))
}

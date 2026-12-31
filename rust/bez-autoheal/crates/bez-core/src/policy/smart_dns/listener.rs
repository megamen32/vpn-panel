//! Shared policy admission, independent of socket binding and DNS wire handling.

use super::{
    best_matching_rule, host_from_input, public_dns_route, resolved_route, DnsScope, ResolvedRoute,
    SmartDnsError, SmartDnsPolicy,
};
use serde::Deserialize;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Assigned by the adapter that owns the listener, never from a policy document.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsListener {
    /// An exclusively client-owned listener with no public or gateway endpoints.
    ClientStandalone {
        bind: IpAddr,
    },
    Local,
    Lan,
    Public,
    Gateway,
    Recovery,
}

/// Startup-only `ruleScope`; omit the field to retain local rules.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ListenerRuleScope {
    #[default]
    Local,
    Desktop,
}

/// The adapter labels provenance at the point where it reads the snapshot.
#[derive(Clone, Copy)]
pub enum DnsPolicyInput<'a> {
    Startup(&'a SmartDnsPolicy),
    GatewaySync(&'a SmartDnsPolicy),
    RestoredGatewaySync(&'a SmartDnsPolicy),
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum ListenerPolicyError {
    #[error("desktop DNS scope requires a client-owned standalone loopback listener")]
    DesktopRequiresClientLoopback,
    #[error("desktop DNS scope accepts only the client supervisor's startup policy, without gateway sync")]
    DesktopRequiresStartupPolicy,
    #[error("policy-only reload cannot change or replace desktop DNS policy; restart required")]
    DesktopRequiresRestart,
}

/// An admitted snapshot paired with its listener and matching scope. No socket,
/// transport, public edge profile, or authorization can be created from it.
#[derive(Debug)]
pub struct ListenerPolicy<'a> {
    listener: DnsListener,
    scope: ListenerRuleScope,
    policy: &'a SmartDnsPolicy,
}

impl<'a> ListenerPolicy<'a> {
    pub fn bind(
        listener: DnsListener,
        scope: ListenerRuleScope,
        gateway_sync_enabled: bool,
        input: DnsPolicyInput<'a>,
    ) -> Result<Self, ListenerPolicyError> {
        if scope == ListenerRuleScope::Desktop {
            match listener {
                DnsListener::ClientStandalone { bind }
                    if bind == IpAddr::V4(Ipv4Addr::LOCALHOST)
                        || bind == IpAddr::V6(Ipv6Addr::LOCALHOST) => {}
                _ => return Err(ListenerPolicyError::DesktopRequiresClientLoopback),
            }
            if gateway_sync_enabled || !matches!(input, DnsPolicyInput::Startup(_)) {
                return Err(ListenerPolicyError::DesktopRequiresStartupPolicy);
            }
        }
        let policy = match input {
            DnsPolicyInput::Startup(policy)
            | DnsPolicyInput::GatewaySync(policy)
            | DnsPolicyInput::RestoredGatewaySync(policy) => policy,
        };
        Ok(Self {
            listener,
            scope,
            policy,
        })
    }

    /// Keep the running listener's identity; a policy-only update never rebinds
    /// any listener. A desktop snapshot can only be replaced by a restart.
    pub fn reload(&self, candidate: Self) -> Result<Self, ListenerPolicyError> {
        if self.scope == ListenerRuleScope::Desktop || candidate.scope == ListenerRuleScope::Desktop
        {
            return Err(ListenerPolicyError::DesktopRequiresRestart);
        }
        Ok(Self {
            listener: self.listener,
            scope: self.scope,
            policy: candidate.policy,
        })
    }

    /// Select a route from the shared rows. Desktop uses only external rows,
    /// with a direct miss rather than the public compatibility fallback.
    pub fn route(&self, input: &str) -> Result<ResolvedRoute, SmartDnsError> {
        let host = host_from_input(input)?;
        let rules = &self.policy.rules;
        let public = self.listener == DnsListener::Public;
        let condition = if self.scope == ListenerRuleScope::Desktop || public {
            DnsScope::ExternalDns
        } else {
            DnsScope::InternalDns
        };
        let matching = best_matching_rule(rules, &host, condition);
        Ok(if public {
            public_dns_route(rules, &host, matching)
        } else {
            resolved_route(matching.and_then(|rule| rule.through.first().copied()))
        })
    }
}

#[cfg(test)]
mod tests;

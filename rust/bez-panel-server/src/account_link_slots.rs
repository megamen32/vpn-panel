//! Individual link slots for an already admitted account. This is distinct
//! from subscription profile generation and endpoint routing/rank selection.

use crate::{
    presentation::{AccountCopyLink, AccountCopyLinkError, AccountSlotView},
    subscription_hysteria2::{encoded, nonempty},
    subscription_vless::{vless_link, VlessDefaults, VlessEndpoint, VlessKind, VlessOptions},
};
use serde_json::Value;
use std::{
    cmp::Ordering,
    collections::{HashMap, HashSet},
};

pub struct ApprovedSlotEndpoint<'a> {
    pub id: &'a str,
    pub label: &'a str,
    pub address: &'a str,
    pub port: u16,
    pub kind: &'a str,
    pub enabled: bool,
    pub sort_order: i32,
    pub config: &'a Value,
    /// String values only, presence and order as seen by legacy Object.entries
    /// on the PostgreSQL query object. Do not recover order from a sorted JSON map.
    pub query: Vec<(&'a str, &'a str)>,
}

pub struct ApprovedSlotSettings<'a, Comparator> {
    /// Authoritative infrastructure catalog order, also the built-in public set.
    pub built_in_order: &'a [&'a str],
    pub defaults: VlessDefaults<'a>,
    pub locale_order: Comparator,
}

/// A populated slot carries authorization material and is deliberately not Debug.
pub struct AccountLinkSlot<'a> {
    id: &'a str,
    label: &'a str,
    url: Option<String>,
    reason: Option<&'static str>,
}

impl<'a> AccountLinkSlot<'a> {
    pub fn id(&self) -> &'a str {
        self.id
    }

    pub fn label(&self) -> &'a str {
        self.label
    }

    pub fn reason(&self) -> Option<&'static str> {
        self.reason
    }

    pub fn url(&self) -> Option<&str> {
        self.url.as_deref()
    }

    /// Keep a typed rendering rejection distinct from absence/unavailability.
    pub fn view(&self) -> Result<AccountSlotView<'_>, AccountCopyLinkError> {
        Ok(AccountSlotView {
            label: self.label,
            reported_available: self.url.is_some(),
            reason: self.reason,
            link: self.url().map(AccountCopyLink::parse).transpose()?,
        })
    }
}

/// Preserve Map's last row for duplicate IDs, stable ordered append of public
/// dynamic products, and the original three distinct unavailable reasons.
pub fn link_slots<'a, C>(
    endpoints: &[ApprovedSlotEndpoint<'a>],
    credential: &str,
    settings: &ApprovedSlotSettings<'a, C>,
) -> Vec<AccountLinkSlot<'a>>
where
    C: Fn(&str, &str) -> Ordering,
{
    let by_id: HashMap<_, _> = endpoints.iter().map(|row| (row.id, row)).collect();
    let built_in: HashSet<_> = settings.built_in_order.iter().copied().collect();
    let mut extra: Vec<_> = endpoints
        .iter()
        .filter(|row| {
            !built_in.contains(row.id) && row.config["public_catalog"].as_bool() == Some(true)
        })
        .collect();
    extra.sort_by(|first, second| {
        first
            .sort_order
            .cmp(&second.sort_order)
            .then_with(|| (settings.locale_order)(first.id, second.id))
    });
    settings
        .built_in_order
        .iter()
        .copied()
        .chain(extra.into_iter().map(|row| row.id))
        .map(|id| {
            let Some(row) = by_id.get(id) else {
                return AccountLinkSlot {
                    id,
                    label: id,
                    url: None,
                    reason: Some("not assigned"),
                };
            };
            let url = account_link(row, credential, &settings.defaults);
            let reason = url.is_none().then_some(if row.enabled {
                "not configured"
            } else {
                "disabled"
            });
            AccountLinkSlot {
                id,
                label: row.label,
                url,
                reason,
            }
        })
        .collect()
}

fn account_link(
    row: &ApprovedSlotEndpoint<'_>,
    credential: &str,
    defaults: &VlessDefaults<'_>,
) -> Option<String> {
    if !row.enabled {
        return None;
    }
    let text = |key| nonempty(row.config[key].as_str());
    if row.kind == "hysteria2" {
        // This account-only URI is not the hy2 subscription variant.
        let sni = text("sni")
            .or_else(|| {
                nonempty(
                    row.query
                        .iter()
                        .find(|(key, _)| *key == "sni")
                        .map(|(_, v)| *v),
                )
            })
            .unwrap_or(row.address);
        let label = if row.label.is_empty() {
            row.id
        } else {
            row.label
        };
        return Some(format!(
            "hysteria2://{}@{}:{}/?sni={}#{}",
            encoded(credential, false),
            row.address,
            row.port,
            encoded(sni, true),
            encoded(label, false),
        ));
    }
    vless_link(
        &VlessEndpoint {
            id: row.id,
            label: row.label,
            address: row.address,
            port: row.port,
            enabled: row.enabled,
            kind: if matches!(row.kind, "" | "vless-reality") {
                VlessKind::Reality
            } else {
                VlessKind::Transport
            },
            query: &row.query,
            public_key: text("public_key"),
            short_id: text("short_id"),
            flow: text("flow"),
            sni: text("sni"),
            fingerprint: text("fingerprint"),
            fragment: text("fragment"),
        },
        credential,
        defaults,
        &VlessOptions::default(),
    )
}

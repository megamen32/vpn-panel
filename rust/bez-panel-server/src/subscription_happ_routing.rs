//! Saved SmartDNS → Happ routing metadata. Reuse the authoritative existing
//! reader and VPN compiler; no discovery, default generation or writes.
use crate::{
    presentation_install::InstallBaseUrl,
    smart_dns_page_native_read::NativeSmartDnsPolicyInputs,
    smart_dns_policy_reader::{read_smart_dns_policy, TrustedPolicyInputs},
    subscription_pg_port::AccountDetails,
    subscription_sqlx::{ApprovedHappRouting, SubscriptionEffectFailure},
    subscription_v2ray::v2ray_body,
};
use axum::http::HeaderValue;
use bez_domain::routing_policy::{compile_vpn_routing_rules, RoutingRule, RoutingTarget};
use serde_json::json;
use std::{collections::HashSet, path::PathBuf};

fn stable_unique(values: &mut Vec<String>) {
    let mut seen = HashSet::new();
    values.retain(|value| seen.insert(value.clone()));
}

// Field order is observable after Base64: serde_json's generic object map is
// not the same insertion-ordered representation as a JavaScript object.
fn object(fields: &[(&str, String)]) -> String {
    let mut result = String::from("{");
    for (i, (key, value)) in fields.iter().enumerate() {
        if i != 0 {
            result.push(',');
        }
        result.push_str(&json!(key).to_string());
        result.push(':');
        result.push_str(value);
    }
    result.push('}');
    result
}

/// Mirrors the policy-present legacy branch. Never manufacture the old
/// no-policy GitHub/host defaults; the approved configured base is required.
pub fn happ_routing_link(
    rules: &[RoutingRule],
    public_base_url: &str,
) -> Result<String, SubscriptionEffectFailure> {
    InstallBaseUrl::parse(public_base_url).map_err(|_| SubscriptionEffectFailure)?;
    let base = public_base_url.trim_end_matches('/');
    let (mut direct_sites, mut direct_ip, mut proxy_sites, mut proxy_ip) =
        (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    for rule in compile_vpn_routing_rules(rules) {
        if rule.through.first() == Some(&RoutingTarget::Direct) {
            direct_sites.extend(rule.domain);
            direct_ip.extend(rule.ip);
        } else {
            proxy_sites.extend(rule.domain);
            proxy_ip.extend(rule.ip);
        }
    }
    direct_sites.push("geosite:category-ru".into());
    direct_ip.push("geoip:ru".into());
    stable_unique(&mut direct_sites);
    stable_unique(&mut direct_ip);
    let literal = |value: &str| json!(value).to_string();
    let wire = object(&[
        ("Name", literal("Relay-managed routing")),
        ("GlobalProxy", literal("true")),
        ("RemoteDNSType", literal("DoH")),
        ("RemoteDNSDomain", literal("https://dns.google/dns-query")),
        ("RemoteDNSIP", literal("8.8.8.8")),
        ("DomesticDNSType", literal("DoU")),
        ("DomesticDNSDomain", literal("77.88.8.8")),
        ("DomesticDNSIP", literal("77.88.8.8")),
        ("Geoipurl", literal(&format!("{base}/geo/geoip.dat"))),
        ("Geositeurl", literal(&format!("{base}/geo/geosite.dat"))),
        ("LastUpdated", literal("")),
        (
            "DnsHosts",
            object(&[
                ("dns.google", literal("8.8.8.8")),
                ("cloudflare-dns.com", literal("1.1.1.1")),
            ]),
        ),
        ("DirectSites", json!(direct_sites).to_string()),
        ("DirectIp", json!(direct_ip).to_string()),
        ("ProxySites", json!(proxy_sites).to_string()),
        ("ProxyIp", json!(proxy_ip).to_string()),
        ("BlockSites", "[]".into()),
        ("BlockIp", "[]".into()),
        ("DomainStrategy", literal("IPIfNonMatch")),
        ("FakeDNS", literal("false")),
    ]);
    Ok(format!("happ://routing/onadd/{}", v2ray_body(&wire)))
}

/// Same approved inputs as the panel's existing saved-policy reader. A
/// missing file uses the explicit authoritative default, never guessed rules.
pub struct SavedHappRouting {
    saved_policy: PathBuf,
    public_base_url: String,
    provider: HeaderValue,
    authority: NativeSmartDnsPolicyInputs,
}
impl SavedHappRouting {
    pub fn new(
        saved_policy: PathBuf,
        public_base_url: String,
        provider: HeaderValue,
        authority: NativeSmartDnsPolicyInputs,
    ) -> Result<Self, SubscriptionEffectFailure> {
        InstallBaseUrl::parse(&public_base_url).map_err(|_| SubscriptionEffectFailure)?;
        if !saved_policy.is_absolute()
            || authority.default_rules.is_empty()
            || authority.protected_proxy_suffixes.is_empty()
            || authority.openai_lan_suffixes.is_empty()
            || provider.is_empty()
        {
            return Err(SubscriptionEffectFailure);
        }
        Ok(Self {
            saved_policy,
            public_base_url,
            provider,
            authority,
        })
    }
}
impl ApprovedHappRouting for SavedHappRouting {
    async fn approved_routing_link(
        &self,
        _: &AccountDetails,
    ) -> Result<String, SubscriptionEffectFailure> {
        fn refs(values: &[String]) -> Vec<&str> {
            values.iter().map(String::as_str).collect()
        }
        let protected = refs(&self.authority.protected_proxy_suffixes);
        let suffixes = refs(&self.authority.openai_lan_suffixes);
        let domains = refs(&self.authority.openai_lan_domains);
        let policy = read_smart_dns_policy(
            &self.saved_policy,
            TrustedPolicyInputs {
                default_rules: &self.authority.default_rules,
                protected_proxy_suffixes: &protected,
                openai_lan_suffixes: &suffixes,
                openai_lan_domains: &domains,
            },
        )
        .await
        .map_err(|_| SubscriptionEffectFailure)?;
        happ_routing_link(policy.rules(), &self.public_base_url)
    }

    fn provider_code(&self) -> HeaderValue {
        self.provider.clone()
    }
}

//! Legacy Happ manual profile selection and Xray presentation over already
//! assigned endpoints. AUTO belongs to a separate, authoritative policy owner.
use super::ApprovedHappJsonProfiles;
use crate::{
    subscription_happ_json::{ManualProfile, PreparedAuto},
    subscription_happ_quality::Quality,
    subscription_pg_port::AccountDetails,
    subscription_sqlx::SubscriptionEffectFailure,
    subscription_sqlx_http::ranking::AssignedEndpoint,
    subscription_token::ScopedBundle,
};
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashSet};

/// The owner supplies the exact approved renderer defaults and both catalog
/// sets. A caller must not substitute request parameters or implicit defaults.
pub struct ApprovedManualHappSettings {
    pub sni: String,
    pub fingerprint: String,
    pub flow: String,
    pub user_facing: BTreeSet<String>,
    pub subscriptions: BTreeSet<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ManualHappNotReady {
    AuthoritativeAutoRequired,
}

const PRIVATE_CIDRS: &[&str] = &[
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/4",
    "240.0.0.0/4",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
];

fn flag(row: &AssignedEndpoint, key: &str) -> Option<bool> {
    row.config.get(key).and_then(Value::as_bool)
}

fn public_catalog(row: &AssignedEndpoint, settings: &ApprovedManualHappSettings) -> bool {
    settings.user_facing.contains(&row.id) || flag(row, "public_catalog") == Some(true)
}

fn relay(row: &AssignedEndpoint) -> bool {
    flag(row, "relay_entry") == Some(true)
        || matches!(
            row.id.as_str(),
            "smart-de-relay"
                | "smart-us-relay"
                | "full-de-relay"
                | "full-us-relay"
                | "fi-helsinki-relay"
        )
}

fn eligible_auto(row: &AssignedEndpoint, settings: &ApprovedManualHappSettings) -> bool {
    row.enabled
        && row.kind == "hysteria2"
        && flag(row, "public_catalog") != Some(false)
        && public_catalog(row, settings)
}

fn text<'a>(config: &'a Value, key: &str) -> Option<&'a str> {
    config
        .get(key)
        .and_then(Value::as_str)
        .filter(|v| !v.is_empty())
}

fn xray_stream(query: &Value) -> Value {
    let transport = text(query, "type").unwrap_or("tcp");
    let security = text(query, "security").unwrap_or("tls");
    let mut tls = json!({});
    if let Some(sni) = text(query, "sni") {
        tls["serverName"] = json!(sni);
    }
    if let Some(fp) = text(query, "fp") {
        tls["fingerprint"] = json!(fp);
    }
    if let Some(alpn) = text(query, "alpn") {
        tls["alpn"] = json!([alpn]);
    }
    let mut result = json!({"network":transport,"security":security});
    let path = text(query, "path").unwrap_or("/");
    let host = text(query, "host");
    match transport {
        "ws" => {
            if tls.get("alpn").is_none() {
                tls["alpn"] = json!(["http/1.1"]);
            }
            result["wsSettings"] = json!({"path":path});
            if let Some(host) = host {
                result["wsSettings"]["host"] = json!(host);
            }
        }
        "xhttp" => {
            let mode = text(query, "mode").unwrap_or("auto");
            let h2 = matches!(text(query, "h2"), Some("true" | "1"));
            result["xhttpSettings"] = json!({"path":path,"mode":mode,"h2":h2});
            if let Some(host) = host {
                result["xhttpSettings"]["host"] = json!(host);
            }
        }
        "httpupgrade" => {
            result["httpupgradeSettings"] = json!({"path":path});
            if let Some(host) = host {
                result["httpupgradeSettings"]["host"] = json!(host);
            }
        }
        "grpc" => {
            result["grpcSettings"] = json!({"serviceName":text(query,"serviceName").unwrap_or("")})
        }
        _ => {}
    }
    if security != "none" {
        result["tlsSettings"] = tls;
    }
    result
}

fn outbound(
    row: &AssignedEndpoint,
    uuid: &str,
    settings: &ApprovedManualHappSettings,
) -> Option<Value> {
    let config = &row.config;
    let query = &config["query"];
    match row.kind.as_str() {
        "hysteria2" => {
            let sni = text(config, "sni")
                .or_else(|| text(query, "sni"))
                .unwrap_or(&row.address);
            Some(json!({
                "tag":row.id,"protocol":"hysteria",
                "settings":{"version":2,"address":row.address,"port":row.port},
                "streamSettings":{"network":"hysteria","security":"tls","tlsSettings":{"serverName":sni},"hysteriaSettings":{"version":2,"auth":uuid}}
            }))
        }
        "vless-reality" => {
            let public_key = text(config, "public_key").or_else(|| text(query, "pbk"))?;
            let short_id = text(config, "short_id").or_else(|| text(query, "sid"))?;
            let flow = text(config, "flow")
                .or_else(|| text(query, "flow"))
                .unwrap_or(&settings.flow);
            let name = text(config, "sni")
                .or_else(|| text(query, "sni"))
                .unwrap_or(&settings.sni);
            let fp = text(config, "fingerprint")
                .or_else(|| text(query, "fp"))
                .unwrap_or(&settings.fingerprint);
            Some(json!({
                "tag":row.id,"protocol":"vless",
                "settings":{"vnext":[{"address":row.address,"port":row.port,"users":[{"id":uuid,"encryption":"none","flow":flow}]}]},
                "streamSettings":{"network":"tcp","security":"reality","realitySettings":{
                    "serverName":name,"fingerprint":fp,"publicKey":public_key,"shortId":short_id
                }}
            }))
        }
        "vless-ws" | "vless-xhttp" | "vless-httpupgrade" | "vless-grpc" => Some(json!({
            "tag":row.id,"protocol":"vless",
            "settings":{"vnext":[{"address":row.address,"port":row.port,"users":[{"id":uuid,"encryption":"none"}]}]},
            "streamSettings":xray_stream(query)
        })),
        _ => None,
    }
}

fn rules(endpoint_id: &str) -> Vec<Value> {
    vec![
        json!({"type":"field","ip":PRIVATE_CIDRS,"outboundTag":"direct"}),
        json!({"type":"field","domain":["domain:google.com","domain:google.ru"],"outboundTag":"direct"}),
        json!({"type":"field","ip":["8.8.8.8"],"outboundTag":"direct"}),
        json!({"type":"field","domain":["geosite:category-ru"],"outboundTag":"direct"}),
        json!({"type":"field","ip":["geoip:ru"],"outboundTag":"direct"}),
        json!({"type":"field","network":"tcp,udp","outboundTag":endpoint_id}),
    ]
}

/// Maintains scope order (not measured AUTO ordering). Do not invoke this
/// slice as a fallback when the existing policy requires a real AUTO document.
pub fn manual_profiles_without_auto<'a>(
    rows: &'a [AssignedEndpoint],
    uuid: &str,
    settings: &ApprovedManualHappSettings,
) -> Result<Vec<ManualProfile<'a>>, ManualHappNotReady> {
    if rows.iter().any(|row| eligible_auto(row, settings)) {
        return Err(ManualHappNotReady::AuthoritativeAutoRequired);
    }
    let mut seen = HashSet::new();
    Ok(rows
        .iter()
        .filter_map(|row| {
            if !row.enabled
                || flag(row, "subscription_pinned") != Some(true)
                || !(settings.subscriptions.contains(&row.id) || public_catalog(row, settings))
                || relay(row)
                || seen.contains(row.id.as_str())
            {
                return None;
            }
            let outbound = outbound(row, uuid, settings)?;
            seen.insert(row.id.as_str());
            Some(ManualProfile {
                endpoint_id: &row.id,
                label: &row.label,
                outbound,
                rules: rules(&row.id),
            })
        })
        .collect())
}

/// Composes only for the proven existing no-AUTO branch. Unready AUTO is
/// propagated as an error; this policy does not supply a fallback.
pub struct ManualHappProfiles(ApprovedManualHappSettings);

impl ManualHappProfiles {
    pub fn new(settings: ApprovedManualHappSettings) -> Self {
        Self(settings)
    }
}

impl ApprovedHappJsonProfiles for ManualHappProfiles {
    async fn prepare_profiles<'a>(
        &'a self,
        scope: &'a ScopedBundle<AccountDetails, AssignedEndpoint>,
        _: &[Quality<'a>],
    ) -> Result<(PreparedAuto, Vec<ManualProfile<'a>>), SubscriptionEffectFailure> {
        manual_profiles_without_auto(&scope.endpoints, &scope.details.xray_uuid, &self.0)
            .map(|profiles| (PreparedAuto::NoEligibleRelay, profiles))
            .map_err(|_| SubscriptionEffectFailure)
    }
}

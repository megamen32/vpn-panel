//! Offline assembly of matched Go resolver and sing-box configs. The existing
//! desktop policy transport must establish the account and approve/freshen the
//! snapshot. A successful compile is not authorization, runtime admission, DNS
//! or HTTPS readiness. Real HTTPS through the synthetic alias depends on
//! the existing protocol sniffing and must be proved on a host before enabling.

use bez_domain::routing_profile::{
    plan, select_action, DnsIntegration, RoutingAction, RoutingConfig, RoutingPolicy,
    RoutingProfile,
};
use bez_domain::standalone_dns_policy::{
    project_desktop_policy_response, MAX_DESKTOP_RESPONSE_BYTES,
};
use bez_platform::policy::smart_dns::compile_smart_dns_go_transport;
use serde_json::{json, Value};
use std::error::Error;
use std::fmt;
use std::io::Read;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::Path;

const GO_PORT: u16 = 21553;
const SYNTHETIC_ROUTE: &str = "203.0.113.1/32";
const CLIENT: &str = "bez-desktop";

pub(crate) struct Candidate {
    go: Value,
    transport: Value,
}

impl Candidate {
    pub(crate) fn go_config(&self) -> &Value {
        &self.go
    }
    pub(crate) fn transport_config(&self) -> &Value {
        &self.transport
    }
}

// Never accidentally log the possibly private desktop rule snapshot.
impl fmt::Debug for Candidate {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("DesktopDnsCandidate")
            .finish_non_exhaustive()
    }
}

pub(crate) fn assemble(
    profile: RoutingConfig,
    platform: &str,
    socks_port: u16,
    client_policy: &[u8],
) -> Result<Candidate, Box<dyn Error>> {
    let checked =
        plan(profile).map_err(|_| "unsupported routing profile for desktop DNS bundle")?;
    select_action(&checked, &[RoutingAction::RouteHostSmart])
        .map_err(|_| "unsupported routing profile for desktop DNS bundle")?;
    let policy = project_desktop_policy_response(client_policy)?
        .ok_or("reviewed desktop Smart DNS policy unavailable")?;
    let mut go = serde_json::to_value(policy)?;
    let reviewed = go["rules"].as_array().is_some_and(|rules| {
        !rules.is_empty()
            && rules
                .iter()
                .all(|row| row["conditions"] == json!(["externalDns"]))
    });
    if !reviewed {
        return Err("snapshot must contain only reviewed desktop DNS scope".into());
    }

    let go_endpoint = SocketAddrV4::new(Ipv4Addr::LOCALHOST, GO_PORT);
    // Do not feed even selected Go domains into a second matcher: the Go
    // process owns DNS decisions. The transport only forwards DNS, sniffs
    // the synthetic path, and dials through the existing SOCKS process.
    let mut transport = compile_smart_dns_go_transport(
        &json!({"rules":[]}),
        platform,
        Path::new(""),
        socks_port,
        go_endpoint,
    )?;
    let tun = transport["inbounds"]
        .as_array_mut()
        .and_then(|inbounds| {
            inbounds
                .iter_mut()
                .find(|row| row["tag"] == "sites" && row["type"] == "tun")
        })
        .ok_or("missing owned desktop DNS transport")?;
    if tun["route_address"] != json!([SYNTHETIC_ROUTE, "198.18.0.0/15"]) {
        return Err("unexpected desktop DNS transport routes".into());
    }
    // Local Go emits a single alias, never wildcard/benchmark fake addresses.
    tun["route_address"] = json!([SYNTHETIC_ROUTE]);

    go["standaloneDns"] = json!({
        "host": go_endpoint.ip(),
        "dnsPort": go_endpoint.port(),
        "answerMode": "local_tun",
        "ruleScope": "desktop"
    });
    go["clients"] = json!({ (CLIENT): {"enabled":true} });
    go["defaultClientId"] = json!(CLIENT);
    Ok(Candidate { go, transport })
}

pub(crate) fn check(args: &[String], stdin: impl Read) -> Result<Option<String>, Box<dyn Error>> {
    if args.first().map(String::as_str) != Some("desktop-dns-bundle-check") {
        return Ok(None);
    }
    let parts: Vec<_> = args.iter().map(String::as_str).collect();
    let [_, "--json", "--platform", platform, "--socks-port", port] = parts.as_slice() else {
        return Err(
            "expected desktop-dns-bundle-check --json --platform macos|windows --socks-port PORT"
                .into(),
        );
    };
    let socks_port = port
        .parse::<u16>()
        .map_err(|_| "invalid Smart DNS SOCKS port")?;
    let mut input = Vec::new();
    stdin
        .take((MAX_DESKTOP_RESPONSE_BYTES + 1) as u64)
        .read_to_end(&mut input)?;
    let candidate = assemble(
        RoutingConfig {
            profile: RoutingProfile::Standalone,
            policy: RoutingPolicy::Smart,
            dns_integration: DnsIntegration::DnsTun,
        },
        platform,
        socks_port,
        &input,
    )?;
    // The safe diagnostic describes the pair, never prints either config.
    let metadata = json!({
        "compile_only": true,
        "network_readiness_verified": false,
        "go_loopback": candidate.go_config()["standaloneDns"]["host"],
        "go_port": candidate.transport_config()["dns"]["servers"][0]["server_port"],
        "synthetic_route": SYNTHETIC_ROUTE,
    });
    Ok(Some(format!("{metadata}\n")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bez_domain::routing_profile::{DnsIntegration, RoutingPolicy, RoutingProfile};
    use serde_json::json;

    const REVISION: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn desktop() -> RoutingConfig {
        RoutingConfig {
            profile: RoutingProfile::Standalone,
            policy: RoutingPolicy::Smart,
            dns_integration: DnsIntegration::DnsTun,
        }
    }

    fn envelope() -> Value {
        json!({
            "desktopSmartDns":{
                "revision":REVISION,
                "rules":[
                    {"id":"example-first","text":"example.test","match":"suffix","through":["vusa","vpn2"],"conditions":["externalDns"]},
                    {"id":"example-exact","text":"direct.example.test","match":"exact","through":["direct"],"conditions":["externalDns"]}
                ]
            },
            "rules":[["proxy",["legacy.example"],[]]],
            "configToken":"must-not-copy"
        })
    }

    fn build(
        profile: RoutingConfig,
        platform: &str,
        port: u16,
        input: Value,
    ) -> Result<Candidate, String> {
        assemble(
            profile,
            platform,
            port,
            &serde_json::to_vec(&input).unwrap(),
        )
        .map_err(|error| error.to_string())
    }

    #[test]
    fn canonical_rule_bundle_is_paired_to_the_same_dedicated_loopback_and_synthetic_address() {
        for platform in ["macos", "windows"] {
            let input = envelope();
            let candidate = build(desktop(), platform, 28108, input.clone()).unwrap();
            assert_eq!(
                candidate.go,
                json!({
                    "standaloneDns":{"host":"127.0.0.1","dnsPort":21553,"answerMode":"local_tun","ruleScope":"desktop"},
                    "clients":{"bez-desktop":{"enabled":true}},
                    "defaultClientId":"bez-desktop",
                    "policyRevision":REVISION,
                    "rules":input["desktopSmartDns"]["rules"],
                })
            );
            assert_eq!(candidate.transport_config()["dns"]["final"], "go-policy");
            assert_eq!(
                candidate.transport["dns"]["servers"][0],
                json!({
                    "type":"udp","tag":"go-policy","server":"127.0.0.1","server_port":21553
                })
            );
            assert_eq!(
                candidate.transport["route"]["default_domain_resolver"],
                "upstream"
            );
            assert!(candidate.transport["dns"].get("rules").is_none());
            assert!(candidate.transport.get("experimental").is_none());
            let tun = candidate.transport["inbounds"]
                .as_array()
                .unwrap()
                .iter()
                .find(|inbound| inbound["tag"] == "sites")
                .unwrap();
            assert_eq!(tun["route_address"], json!(["203.0.113.1/32"]));
            assert!(!candidate.transport.to_string().contains("example.test"));
            assert!(!candidate.transport.to_string().contains("must-not-copy"));
        }
    }

    #[test]
    fn unavailable_policy_bad_mode_and_port_conflicts_never_make_a_candidate() {
        let missing = build(
            desktop(),
            "macos",
            28108,
            json!({"rules":envelope()["desktopSmartDns"]["rules"]}),
        )
        .unwrap_err();
        assert!(missing.contains("reviewed desktop Smart DNS policy unavailable"));
        assert!(
            build(desktop(), "macos", 28108, json!({"desktopSmartDns":null}))
                .unwrap_err()
                .contains("snapshot")
        );
        for profile in [
            RoutingConfig {
                dns_integration: DnsIntegration::DnsOnly,
                ..desktop()
            },
            RoutingConfig {
                policy: RoutingPolicy::Full,
                ..desktop()
            },
            RoutingConfig {
                profile: RoutingProfile::Gateway,
                ..desktop()
            },
        ] {
            assert!(build(profile, "macos", 28108, envelope())
                .unwrap_err()
                .contains("unsupported"));
        }
        for conflict in [0, 53, 21553, 28153] {
            assert!(build(desktop(), "macos", conflict, envelope())
                .unwrap_err()
                .contains("port"));
        }
        assert!(build(desktop(), "linux", 28108, envelope())
            .unwrap_err()
            .contains("platform"));
    }
}

#[cfg(test)]
mod reviewed_scope_tests {
    use super::*;

    #[test]
    fn rejects_scope_that_was_not_exclusively_reviewed_for_desktop() {
        for conditions in [
            json!(["internalDns"]),
            json!(["externalDns", "internalDns"]),
        ] {
            let input = json!({"desktopSmartDns":{
                "revision":"0".repeat(64),
                "rules":[{"id":"fixture","text":"fixture.example","match":"exact","through":["direct"],"conditions":conditions}]
            }});
            let error = assemble(
                RoutingConfig {
                    profile: RoutingProfile::Standalone,
                    policy: RoutingPolicy::Smart,
                    dns_integration: DnsIntegration::DnsTun,
                },
                "macos",
                28108,
                &serde_json::to_vec(&input).unwrap(),
            )
            .unwrap_err();
            assert!(error.to_string().contains("reviewed desktop DNS scope"));
        }
    }
}

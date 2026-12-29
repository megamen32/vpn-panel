//! Pure rules of the full VPN on Android.
//!
//! Android itself opens the tunnel and leaves this app outside of it, so the
//! one engine takes the packets of all other programs directly and its own
//! traffic needs no special way. A site is chosen by its name: programs get a
//! stand-in address, and the engine turns it back into the name.
use serde_json::{json, Value};

/// The tunnel among the engine's inbounds.
pub const TUNNEL: &str = "bez-tunnel";
/// Answers questions about names that come out of the tunnel.
const NAMES: &str = "bez-tunnel-names";
const MTU: u32 = 1500;
/// Stand-in addresses that programs get for a site.
const STAND_INS: &str = "198.18.0.0/15";
const HOW_MANY: u32 = 65_535;

/// The outbound that goes to a site without a VPN server.
fn direct(outbounds: &[Value]) -> Option<&str> {
    outbounds
        .iter()
        .find(|outbound| outbound["protocol"] == "freedom")
        .and_then(|outbound| outbound["tag"].as_str())
}

/// The engine's configuration while the tunnel is on.
pub fn engine(source: &Value) -> Result<Value, String> {
    let source = &bez_domain::reserve::past_tunnels(source.clone());
    let outbounds = source["outbounds"]
        .as_array()
        .ok_or("в настройках ядра нет серверов")?;
    let inbounds = source["inbounds"].as_array().cloned().unwrap_or_default();
    let rules = source["routing"]["rules"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let resolvers = source["dns"]["servers"]
        .as_array()
        .cloned()
        .unwrap_or_else(|| vec![json!("localhost")]);

    let names =
        json!({"type":"field","ruleTag":NAMES,"inboundTag":[TUNNEL],"port":53,"outboundTag":NAMES});
    // The home network has to stay within reach.
    let home = direct(outbounds).map(|tag| {
        json!({"type":"field","ruleTag":"bez-tunnel-home","inboundTag":[TUNNEL],
            "ip":["geoip:private"],"outboundTag":tag})
    });
    let tunnel = json!({
        "tag":TUNNEL,"protocol":"tun","settings":{"name":"bezvpn","MTU":MTU},
        "sniffing":{"enabled":true,"destOverride":["fakedns","http","tls","quic"]},
    });

    let mut config = source.clone();
    config["inbounds"] = inbounds.into_iter().chain([tunnel]).collect();
    config["outbounds"] = outbounds
        .iter()
        .cloned()
        .chain([json!({"tag":NAMES,"protocol":"dns","settings":{"nonIPQuery":"reject"}})])
        .collect();
    config["routing"]["rules"] = [names].into_iter().chain(home).chain(rules).collect();
    config["fakedns"] = json!({"ipPool":STAND_INS,"poolSize":HOW_MANY});
    config["dns"]["servers"] = [json!("fakedns")].into_iter().chain(resolvers).collect();
    config["dns"]["queryStrategy"] = json!("UseIPv4");
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn source() -> Value {
        json!({
            "inbounds":[{"tag":"socks-in","protocol":"socks"}],
            "outbounds":[{"tag":"server","protocol":"vless"},{"tag":"past","protocol":"freedom"}],
            "routing":{"domainStrategy":"IPIfNonMatch","rules":[{"type":"field","outboundTag":"server"}]},
        })
    }

    #[test]
    fn questions_and_the_home_network_come_before_the_rules_of_the_person() {
        let config = engine(&source()).unwrap();
        let ways = config["routing"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .map(|rule| rule["outboundTag"].as_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(ways, [NAMES, "past", "server"]);
        assert_eq!(config["routing"]["domainStrategy"], "IPIfNonMatch");
    }

    #[test]
    fn everything_the_engine_had_stays() {
        let config = engine(&source()).unwrap();
        assert_eq!(config["inbounds"][0], source()["inbounds"][0]);
        assert_eq!(config["inbounds"][1]["tag"], TUNNEL);
        assert_eq!(config["outbounds"][0], source()["outbounds"][0]);
        assert_eq!(config["dns"]["servers"], json!(["fakedns", "localhost"]));
    }

    #[test]
    fn resolvers_of_the_subscription_stay_behind_the_stand_ins() {
        let mut with = source();
        with["dns"] = json!({"servers":["https://dns.example/query"]});
        assert_eq!(
            engine(&with).unwrap()["dns"]["servers"],
            json!(["fakedns", "https://dns.example/query"])
        );
    }

    #[test]
    fn a_configuration_without_servers_is_refused() {
        assert!(engine(&json!({})).is_err());
    }
}

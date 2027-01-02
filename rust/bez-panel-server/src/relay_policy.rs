use serde_json::{json, Value as V};

pub fn private_destination_rule() -> V {
    json!({"type":"field","ip":["geoip:private"],"outboundTag":"block"})
}

// Explicit default: an unmatched connection or an unavailable exit is not a
// license to open a socket to the destination requested by a client.
pub fn relay_outbounds(exits: Vec<V>) -> Result<Vec<V>, String> {
    if exits.is_empty()
        || exits.iter().any(|o| {
            !matches!(o["protocol"].as_str(), Some("vless" | "hysteria" | "socks"))
                || o["tag"] == "block"
        })
    {
        return Err("unsupported relay outbound".into());
    }
    Ok(
        std::iter::once(json!({"tag":"block","protocol":"blackhole"}))
            .chain(exits)
            .collect(),
    )
}

fn literal_pin(value: &V) -> Result<std::net::IpAddr, String> {
    use std::net::IpAddr;
    let pin: IpAddr = value
        .as_str()
        .and_then(|ip| ip.parse().ok())
        .ok_or("missing literal relay exit pin")?;
    if pin.is_loopback()
        || pin.is_unspecified()
        || pin.is_multicast()
        || matches!(pin, IpAddr::V4(v4) if v4.is_private() || v4.is_link_local()
            || v4.is_broadcast() || v4.octets()[0] == 0)
        || matches!(pin, IpAddr::V6(v6) if v6.segments()[0] & 0xe000 != 0x2000)
    {
        return Err("relay exit pin cannot be local, unspecified, or multicast".into());
    }
    Ok(pin)
}

pub fn validate_pin_map(pins: &V) -> Result<&serde_json::Map<String, V>, String> {
    let pins = pins.as_object().filter(|map| !map.is_empty()).ok_or(
        "stage relay_exit_pins as a nonempty object in protected server_configs before deploying",
    )?;
    for (tag, address) in pins {
        if tag.is_empty() || tag == "block" {
            return Err("invalid relay exit tag".into());
        }
        literal_pin(address)?;
    }
    Ok(pins)
}

// Prepare a new protected secure config; the actual writer must still validate
// the map against the exact generated outbounds before persisting this copy.
pub fn stage_relay_pins(raw: &V, role: &str, pins: &V) -> Result<V, String> {
    let role = match role {
        "ru" => "ru-smart",
        "ru-smart" | "ru-full" | "ru-combined" | "regional-relays" => role,
        _ => return Err("unknown relay server".into()),
    };
    validate_pin_map(pins)?;
    let mut candidate = raw.clone();
    let servers = candidate
        .get_mut("server_configs")
        .and_then(V::as_object_mut)
        .ok_or("invalid server configs")?;
    let server = servers
        .entry(role.to_owned())
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .ok_or("invalid relay server config")?;
    server.insert("relay_exit_pins".into(), pins.clone());
    Ok(candidate)
}

fn preserve_tls_identity(outbound: &mut V, original: &str) -> Result<(), String> {
    if outbound["streamSettings"]["security"] != "tls" {
        return Ok(());
    }
    let settings = &mut outbound["streamSettings"]["tlsSettings"];
    if settings.is_null() {
        *settings = json!({});
    }
    let settings = settings.as_object_mut().ok_or("invalid TLS settings")?;
    match settings.get("serverName") {
        Some(V::String(name)) if !name.is_empty() => (),
        None | Some(V::Null) | Some(V::String(_)) => {
            settings.insert("serverName".into(), json!(original));
        }
        _ => return Err("invalid TLS server name".into()),
    }
    Ok(())
}

// Pin every transport socket by outbound tag, without changing SNI/Host.
// Only existing runner-generated shapes are supported; unverified local
// helpers are deliberately not accepted as egress.
pub fn pin_exits(config: V, pins: &V) -> Result<V, String> {
    use std::net::IpAddr;
    let pins = validate_pin_map(pins)?;
    if config["inbounds"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|inbound| {
            inbound["streamSettings"]["security"] == "reality"
                && !inbound["streamSettings"]["realitySettings"]["dest"]
                    .as_str()
                    .and_then(|dest| dest.parse::<std::net::SocketAddr>().ok())
                    .is_some_and(|dest| dest.ip().is_loopback() && dest.port() != 0)
        })
    {
        return Err("relay Reality camouflage must use a fixed local listener".into());
    }
    let outbounds = config["outbounds"]
        .as_array()
        .ok_or("relay has no outbounds")?;
    if outbounds.first() != Some(&json!({"tag":"block","protocol":"blackhole"}))
        || outbounds.len() != pins.len() + 1
    {
        return Err("relay needs exactly one private pin per exit outbound tag".into());
    }
    let tags: std::collections::BTreeSet<_> = outbounds
        .iter()
        .skip(1)
        .filter_map(|outbound| outbound["tag"].as_str())
        .collect();
    if tags.len() != pins.len() || tags.contains("block") {
        return Err("relay output tags must be unique".into());
    }
    let mut candidate = config.clone();
    for (index, outbound) in outbounds.iter().enumerate().skip(1) {
        let tag = outbound["tag"].as_str().ok_or("missing outbound tag")?;
        let pin = literal_pin(pins.get(tag).ok_or("missing literal relay exit pin")?)?;
        let pointer = match outbound["protocol"].as_str() {
            Some("vless") if outbound["settings"]["vnext"].as_array().map(Vec::len) == Some(1) => {
                "/settings/vnext/0/address"
            }
            Some("hysteria") => "/settings/address",
            Some("socks")
                if outbound["settings"]["servers"].as_array().map(Vec::len) == Some(1)
                    && outbounds.iter().any(|dialer| {
                        dialer["tag"] == outbound["streamSettings"]["sockopt"]["dialerProxy"]
                            && matches!(dialer["protocol"].as_str(), Some("vless" | "hysteria"))
                    }) =>
            {
                "/settings/servers/0/address"
            }
            _ => {
                return Err("relay transport must dial a reviewed exit, not a local helper".into())
            }
        };
        let original = outbound
            .pointer(pointer)
            .and_then(V::as_str)
            .filter(|address| !address.is_empty())
            .ok_or("relay transport is missing its address")?;
        if original.parse::<IpAddr>().is_ok_and(|ip| ip != pin) {
            return Err("relay exit pin conflicts with the configured literal address".into());
        }
        let outbound = &mut candidate["outbounds"][index];
        preserve_tls_identity(outbound, original)?;
        *outbound
            .pointer_mut(pointer)
            .ok_or("relay transport is missing its address")? = json!(pin);
    }
    Ok(candidate)
}

// A separate XHTTP download block dials its own address, which no pin covers.
fn has_download_settings(stream: &V) -> bool {
    ["xhttpSettings", "splithttpSettings"].iter().any(|key| {
        let settings = &stream[*key];
        !settings["downloadSettings"].is_null() || !settings["extra"]["downloadSettings"].is_null()
    })
}

// The HAOS lane is TCP transport recovery for a finite set of VPS endpoints,
// not a general browsing proxy. Keep the existing inbound identity and port.
pub fn lane(legacy: &V, exit: &V, targets: &V, pins: &V) -> Result<V, String> {
    use std::net::IpAddr;
    let listen = legacy["listen"]
        .as_str()
        .and_then(|ip| ip.parse::<std::net::Ipv4Addr>().ok())
        .filter(|ip| matches!(ip.octets(), [100, 64..=127, _, _]))
        .ok_or("lane inbound must listen on its tailnet IPv4 address")?;
    if legacy["protocol"] != "vless"
        || exit["protocol"] != "vless"
        || !matches!(
            exit["streamSettings"]["security"].as_str(),
            Some("tls" | "reality")
        )
        || !exit["streamSettings"]["sockopt"]["dialerProxy"].is_null()
        || !exit["proxySettings"].is_null()
        || has_download_settings(&exit["streamSettings"])
    {
        return Err(
            "lane requires VLESS ingress and an independent authenticated VLESS exit".into(),
        );
    }
    let targets = targets
        .as_array()
        .filter(|v| !v.is_empty())
        .ok_or("missing lane target IPs")?
        .iter()
        .map(|value| {
            value
                .as_str()
                .and_then(|s| s.parse::<IpAddr>().ok())
                .ok_or("lane target must be an exact IP")
        })
        .collect::<Result<Vec<_>, _>>()?;
    let listen_port = legacy["port"]
        .as_u64()
        .and_then(|port| u16::try_from(port).ok())
        .filter(|port| *port != 0)
        .ok_or("invalid lane inbound port")?;
    let inbound = json!({"tag":"vps-lane","listen":listen,"port":listen_port,
        "protocol":"vless","settings":{"clients":legacy["settings"]["clients"].as_array()
            .filter(|clients| !clients.is_empty()).ok_or("missing lane clients")?, "decryption":"none"}});
    pin_exits(
        json!({"inbounds":[inbound],"outbounds":relay_outbounds(vec![exit.clone()])?,
        "routing":{"domainStrategy":"AsIs","rules":[private_destination_rule(),
            {"type":"field","inboundTag":["vps-lane"],"ip":targets,"network":"tcp","outboundTag":exit["tag"]}]}}),
        pins,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pinned_tls_keeps_the_original_server_identity() {
        let exit = json!({"tag":"exit","protocol":"vless","settings":{"vnext":[
            {"address":"exit.example.test","port":443}]},"streamSettings":{
            "security":"tls","wsSettings":{"host":"edge.example.test"}}});
        for (settings, expected) in [
            (V::Null, "exit.example.test"),
            (json!({}), "exit.example.test"),
            (json!({"serverName":""}), "exit.example.test"),
            (
                json!({"serverName":"certificate.example.test"}),
                "certificate.example.test",
            ),
        ] {
            let mut candidate = exit.clone();
            candidate["streamSettings"]["tlsSettings"] = settings;
            let config = json!({"outbounds":relay_outbounds(vec![candidate]).unwrap()});
            let result = pin_exits(config, &json!({"exit":"192.0.2.2"})).unwrap();
            let outbound = &result["outbounds"][1];
            assert_eq!(outbound["settings"]["vnext"][0]["address"], "192.0.2.2");
            assert_eq!(
                outbound["streamSettings"]["tlsSettings"]["serverName"],
                expected
            );
            assert_eq!(
                outbound["streamSettings"]["wsSettings"]["host"],
                "edge.example.test"
            );
        }
    }

    #[test]
    fn staging_relay_pins_preserves_other_roles_and_rejects_invalid_maps() {
        let raw = json!({"nodes":[],"server_configs":{
            "ru":{"relay_uuid":"fixture"},
            "de":{"some_setting":"unchanged"},
            "regional-relays":{"another_setting":"keep"}
        }});
        let approved = json!({"exit":"192.0.2.2"});
        let staged = stage_relay_pins(&raw, "regional-relays", &approved).unwrap();
        assert!(raw["server_configs"]["regional-relays"]
            .get("relay_exit_pins")
            .is_none());
        assert_eq!(
            staged["server_configs"]["regional-relays"]["relay_exit_pins"],
            approved
        );
        assert_eq!(
            staged["server_configs"]["regional-relays"]["another_setting"],
            "keep"
        );
        assert_eq!(staged["server_configs"]["de"], raw["server_configs"]["de"]);
        assert_eq!(staged["server_configs"]["ru"], raw["server_configs"]["ru"]);
        for invalid in [
            json!({}),
            json!({"exit":"exit.example.test"}),
            json!({"exit":"127.0.0.1"}),
        ] {
            assert!(stage_relay_pins(&raw, "regional-relays", &invalid).is_err());
        }
        assert!(stage_relay_pins(&raw, "de", &approved).is_err());
    }

    #[test]
    fn relay_role_denies_default_and_refuses_unreviewed_outbounds() {
        let vless = json!({"tag":"exit","protocol":"vless","settings":{"vnext":[{"address":"exit.example.test","port":443}]}});
        let cfg = json!({"outbounds":relay_outbounds(vec![vless]).unwrap()});
        assert!(pin_exits(cfg.clone(), &json!({})).is_err());
        assert!(pin_exits(cfg.clone(), &json!({"exit":"exit.example.test"})).is_err());
        assert!(pin_exits(cfg.clone(), &json!({"wrong":"192.0.2.2"})).is_err());
        assert!(relay_outbounds(vec![json!({"tag":"direct","protocol":"freedom"})]).is_err());
        assert!(pin_exits(
            json!({"outbounds":[cfg["outbounds"][0],{"tag":"proxy","protocol":"socks",
                "settings":{"servers":[{"address":"proxy.example.test","port":1080}]}}]}),
            &json!({"proxy":"192.0.2.2"})
        )
        .is_err());
        let pinned = pin_exits(cfg, &json!({"exit":"192.0.2.2"})).unwrap();
        assert_eq!(pinned["outbounds"][0]["protocol"], "blackhole");
        assert_eq!(
            pinned["outbounds"][1]["settings"]["vnext"][0]["address"],
            "192.0.2.2"
        );
        assert!(pin_exits(pinned, &json!({"exit":"192.0.2.3"})).is_err());
    }

    #[test]
    fn lane_refuses_a_second_download_address() {
        for (key, nested) in [
            ("xhttpSettings", false),
            ("xhttpSettings", true),
            ("splithttpSettings", false),
            ("splithttpSettings", true),
        ] {
            let download = json!({"downloadSettings":{"address":"192.0.2.9","port":443}});
            let mut stream = json!({"security":"tls"});
            stream[key] = if nested {
                json!({"extra":download})
            } else {
                download
            };
            assert!(has_download_settings(&stream));
        }
        assert!(!has_download_settings(
            &json!({"security":"tls","xhttpSettings":{"path":"/x"}})
        ));
    }
}

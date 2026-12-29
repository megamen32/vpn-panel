use super::*;

const MEDIA: [(&str, u16); 2] = [("udp", 3478), ("tcp", 443)];

pub fn voice_port(engine: &Value) -> Value {
    engine["inbounds"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|i| i["tag"] == "bez-live-voice")
        .map_or(Value::Null, |i| i["port"].clone())
}

pub fn prepare_voice(
    engine: &mut Value,
    sticky: &str,
    port: u16,
) -> Result<(), SmartDnsCompilerError> {
    let invalid = || SmartDnsCompilerError::InvalidInput("missing Claude routing policy".into());
    let rules = engine["routing"]["rules"]
        .as_array_mut()
        .ok_or_else(invalid)?;
    let index = rules
        .iter()
        .position(|r| {
            r["balancerTag"] == sticky
                && r["domain"]
                    .as_array()
                    .is_some_and(|d| d.iter().any(|s| s == "domain:claude.ai"))
        })
        .ok_or_else(invalid)?;
    rules.splice(index..index,MEDIA.map(|(network,port)|json!({"type":"field","ruleTag":format!("bez-live-{network}"),"inboundTag":["bez-live-voice"],"network":network,"port":port,"balancerTag":sticky})));
    let inbounds = engine["inbounds"].as_array_mut().ok_or_else(invalid)?;
    for i in inbounds.iter_mut().filter(|i| {
        i["protocol"] == "socks"
            && i["listen"] == "127.0.0.1"
            && i["tag"]
                .as_str()
                .is_some_and(|t| t.starts_with("bez-canary-node-"))
    }) {
        i["settings"]["udp"] = json!(true);
    }
    inbounds.push(json!({"tag":"bez-live-voice","listen":"127.0.0.1","port":port,"protocol":"socks","settings":{"udp":true,"auth":"noauth"}}));
    Ok(())
}

pub fn validated_voice_hosts(
    value: &Value,
) -> Result<Vec<std::net::Ipv4Addr>, SmartDnsCompilerError> {
    let invalid = || SmartDnsCompilerError::InvalidInput("invalid Claude media addresses".into());
    let ips =
        serde_json::from_value::<Vec<std::net::Ipv4Addr>>(value.clone()).map_err(|_| invalid())?;
    if ips.len() > 8
        || ips
            .iter()
            .any(|ip| !crate::policy::egress::public_ip((*ip).into()))
    {
        return Err(invalid());
    }
    Ok(ips)
}

pub fn voice_hosts(engine: &Value) -> Value {
    engine["routing"]["rules"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|rule| rule["ruleTag"] == "bez-voice-udp")
        .map_or_else(|| json!([]), |rule| rule["ip"].clone())
}

pub fn install_voice(
    engine: &mut Value,
    input: &Value,
    sticky: &str,
) -> Result<(), SmartDnsCompilerError> {
    let ips = validated_voice_hosts(input)?;
    if ips.is_empty() {
        return Ok(());
    }
    let invalid = || {
        SmartDnsCompilerError::InvalidInput(
            "Claude Voice needs a sticky Claude group and SOCKS".into(),
        )
    };
    let rules = engine["routing"]["rules"].as_array().ok_or_else(invalid)?;
    let index = rules
        .iter()
        .position(|r| {
            r["balancerTag"] == sticky
                && r["domain"]
                    .as_array()
                    .is_some_and(|ds| ds.iter().any(|d| d == "domain:claude.ai"))
        })
        .ok_or_else(invalid)?;
    let tag = rules[index]["balancerTag"].clone();
    let socks = engine["inbounds"]
        .as_array_mut()
        .into_iter()
        .flatten()
        .find(|i| i["protocol"] == "socks")
        .ok_or_else(invalid)?;
    socks["settings"]["udp"] = json!(true);
    for inbound in engine["inbounds"].as_array_mut().ok_or_else(invalid)? {
        if inbound["protocol"] == "socks"
            && inbound["listen"] == "127.0.0.1"
            && inbound["tag"]
                .as_str()
                .is_some_and(|tag| tag.starts_with("bez-canary-node-"))
        {
            inbound["settings"]["udp"] = json!(true);
        }
    }
    engine["routing"]["rules"].as_array_mut().ok_or_else(invalid)?.splice(index..index, MEDIA.map(|(network,port)| json!({
        "ruleTag":format!("bez-voice-{network}"),"type":"field","ip":ips,"network":network,"port":port,"balancerTag":tag
    })));
    Ok(())
}

pub(super) fn capture_voice(
    input: &Value,
    tun: &mut Value,
    rules: &mut Vec<Value>,
) -> Result<(), SmartDnsCompilerError> {
    let cidrs = validated_voice_hosts(input)?
        .iter()
        .map(|ip| format!("{ip}/32"))
        .collect::<Vec<_>>();
    if cidrs.is_empty() {
        return Ok(());
    }
    tun["route_address"]
        .as_array_mut()
        .unwrap()
        .extend(cidrs.iter().map(|s| json!(s)));
    rules.extend(MEDIA.map(|(network,port)| json!({"inbound":["sites"],"ip_cidr":cidrs,"network":network,"port":[port],"action":"route","outbound":"xray"})));
    // The kernel captures a host, so return every other port to the physical interface.
    rules.push(json!({"inbound":["sites"],"ip_cidr":cidrs,"action":"route","outbound":"direct"}));
    Ok(())
}

#[test]
fn voice_rotation() {
    for ip in ["8.8.4.4", "1.1.1.1"] {
        let mut engine = json!({"inbounds":[{"protocol":"socks","settings":{}}],"routing":{"rules":[
            {"ruleTag":"bez-egress-guard-claude","domain":["domain:claude.ai"],"balancerTag":"bez-egress-guard-claude"},
            {"outboundTag":"direct"}]}});
        install_voice(&mut engine, &json!([ip]), "bez-egress-guard-claude").unwrap();
        let dns = compile_smart_dns_config(
            &json!({"rules":[],"claudeVoice":voice_hosts(&engine)}),
            "macos",
            Path::new("cache"),
            28108,
        )
        .unwrap();
        assert_eq!(dns["inbounds"][1]["route_address"][2], format!("{ip}/32"));
        assert_eq!(engine["inbounds"][0]["settings"]["udp"], true);
        for (i, network, port) in [(0, "udp", 3478), (1, "tcp", 443)] {
            let capture = &dns["route"]["rules"][3 + i];
            let rule = &engine["routing"]["rules"][i];
            assert_eq!(capture["ip_cidr"], json!([format!("{ip}/32")]));
            assert_eq!(capture["network"], network);
            assert_eq!(capture["port"], json!([port]));
            assert_eq!(capture["outbound"], "xray");
            assert_eq!(rule["ip"], json!([ip]));
            assert_eq!(rule["network"], network);
            assert_eq!(rule["port"], port);
            assert_eq!(rule["balancerTag"], "bez-egress-guard-claude");
        }
        assert_eq!(dns["route"]["rules"][5]["outbound"], "direct");
        assert_eq!(engine["routing"]["rules"][3]["outboundTag"], "direct");
    }
    for invalid in ["127.0.0.1", "10.0.0.1", "8.8.8.0/24", "203.0.113.1"] {
        assert!(compile_smart_dns_config(
            &json!({"rules":[],"claudeVoice":[invalid]}),
            "macos",
            Path::new("cache"),
            28108
        )
        .is_err());
    }
}

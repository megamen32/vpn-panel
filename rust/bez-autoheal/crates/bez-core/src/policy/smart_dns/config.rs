//! The settings of the program that answers names.
use super::*;

/// Compile the platform-neutral Smart DNS policy into the sing-box config
/// consumed by the macOS and Windows adapters.
pub fn compile_smart_dns_config(
    payload: &Value,
    platform: &str,
    cache_path: &Path,
    socks_port: u16,
) -> Result<Value, SmartDnsCompilerError> {
    let resolver_port = match platform {
        "macos" => SMART_DNS_MACOS_PORT,
        "windows" => SMART_DNS_WINDOWS_PORT,
        _ => {
            return Err(SmartDnsCompilerError::InvalidInput(
                "invalid Smart DNS platform".into(),
            ))
        }
    };
    if !(1024..=u16::MAX).contains(&socks_port) || socks_port == resolver_port {
        return Err(SmartDnsCompilerError::InvalidInput(
            "invalid Smart DNS SOCKS port".into(),
        ));
    }
    let (dns_rules, sites) = compile_rules(&payload["rules"])?;

    let mut inbounds = vec![
        json!({"type": "direct", "tag": "dns", "listen": SMART_DNS_LOCAL, "listen_port": resolver_port}),
        json!({"type": "tun", "tag": "sites", "address": ["172.31.255.249/30"], "auto_route": true, "route_address": [format!("{SMART_DNS_SITE_IP}/32"), SMART_DNS_VIRTUAL_NET], "stack": "system"}),
    ];
    let listeners = if platform == "windows" {
        json!(["dns", "dns6"])
    } else {
        json!(["dns"])
    };
    let mut route_rules = vec![
        // sing-box now and then loses a question that comes while it still opens
        // the conversation. Reading the question first closes that gap.
        json!({"inbound": listeners, "network": "udp", "action": "sniff", "sniffer": ["dns"]}),
        json!({"inbound": listeners, "action": "hijack-dns"}),
        json!({"inbound": ["sites"], "ip_cidr": [format!("{SMART_DNS_SITE_IP}/32")], "action": "sniff", "sniffer": ["tls", "http"]}),
    ];
    if platform == "macos" {
        if let Some(input) = payload.get("claudeVoice") {
            capture_voice(input, &mut inbounds[1], &mut route_rules)?;
        }
    }
    route_rules.extend(sites);
    route_rules.extend([
        json!({"inbound": ["sites"], "action": "resolve", "server": "upstream", "strategy": "ipv4_only"}),
        json!({"inbound": ["sites"], "ip_cidr": ["0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4"], "action": "reject"}),
        json!({"inbound": ["sites"], "network": "tcp", "port": [80, 443], "ip_cidr": ["0.0.0.0/0"], "action": "route", "outbound": "xray"}),
        json!({"inbound": ["sites"], "action": "reject"}),
    ]);
    if platform == "windows" {
        inbounds.insert(
            1,
            json!({"type": "direct", "tag": "dns6", "listen": "::1", "listen_port": 53}),
        );
        inbounds.last_mut().unwrap()["interface_name"] = json!("BezVPN Smart DNS");
        route_rules.insert(
            2,
            json!({"inbound": ["sites"], "port": [53], "action": "hijack-dns"}),
        );
    }
    let mut outbounds = vec![
        json!({"type":"direct","tag":"direct"}),
        json!({"type":"socks","tag":"xray","server":SMART_DNS_LOCAL,"server_port":socks_port}),
    ];
    if platform == "macos" && !payload["voicePort"].is_null() {
        let port = payload["voicePort"]
            .as_u64()
            .filter(|p| (1024..=65535).contains(p))
            .ok_or_else(|| SmartDnsCompilerError::InvalidInput("invalid media port".into()))?;
        inbounds.push(json!({"type":"tun","tag":"voice","address":["172.31.255.245/30"],"auto_route":false,"stack":"system"}));
        outbounds.push(
            json!({"type":"socks","tag":"voice","server":SMART_DNS_LOCAL,"server_port":port}),
        );
        route_rules.extend([("udp",3478),("tcp",443)].map(|(network,port)|json!({"inbound":["voice"],"network":network,"port":[port],"action":"route","outbound":"voice"})));
    }
    Ok(json!({
        "log": {"level": "warn"},
        "experimental": {"cache_file": {"enabled": true, "path": cache_path.to_string_lossy(), "store_fakeip": true}},
        "dns": {"servers": [{"type": "https", "tag": "upstream", "server": SMART_DNS_UPSTREAM_IP, "tls": {"server_name": SMART_DNS_UPSTREAM_HOST}}, {"type": "fakeip", "tag": "virtual", "inet4_range": SMART_DNS_VIRTUAL_NET}], "rules": dns_rules, "final": "upstream", "independent_cache": true},
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": {"final": "direct", "auto_detect_interface": true, "default_domain_resolver": "upstream", "rules": route_rules}
    }))
}

/// DNS rule lowering shared by the Rust resolver and the legacy config renderer.
pub(super) fn compile_rules(
    rules: &Value,
) -> Result<(Vec<Value>, Vec<Value>), SmartDnsCompilerError> {
    let rules = rules
        .as_array()
        .ok_or_else(|| SmartDnsCompilerError::InvalidInput("invalid Smart DNS rules".into()))?;
    if rules.len() > 4096 {
        return Err(SmartDnsCompilerError::InvalidInput(
            "invalid Smart DNS rules".into(),
        ));
    }

    let mut dns_rules = vec![json!({
        "domain": ["bez-smart-dns.invalid"],
        "query_type": ["A"],
        "action": "predefined",
        "answer": ["bez-smart-dns.invalid. 30 IN A 127.0.0.1"]
    })];
    let mut sites = Vec::new();
    let mut exact = std::collections::BTreeMap::<String, (usize, String)>::new();
    let mut suffix = std::collections::BTreeMap::<String, (usize, String)>::new();

    for (index, rule) in rules.iter().enumerate() {
        let row = rule
            .as_array()
            .ok_or_else(|| SmartDnsCompilerError::InvalidInput("invalid Smart DNS rule".into()))?;
        if row.len() != 3 {
            return Err(SmartDnsCompilerError::InvalidInput(
                "invalid Smart DNS rule".into(),
            ));
        }
        let action = row[0].as_str().ok_or_else(|| {
            SmartDnsCompilerError::InvalidInput("invalid Smart DNS rule action".into())
        })?;
        let suffixes = string_list(&row[1])?;
        let names = string_list(&row[2])?;
        let mut domains = names.clone();
        domains.extend(suffixes.iter().cloned());
        domains.sort();
        domains.dedup();
        let mut matcher = serde_json::Map::new();
        if !suffixes.is_empty() {
            matcher.insert("domain_suffix".into(), json!(suffixes));
        }
        if !names.is_empty() {
            matcher.insert("domain".into(), json!(names));
        }
        if matcher.is_empty() {
            continue;
        }
        match action {
            "proxy" => {
                dns_rules.push(json!({
                    "domain": domains,
                    "query_type": ["A"],
                    "action": "predefined",
                    "answer": [format!("*. 5 IN A {SMART_DNS_SITE_IP}")]
                }));
                if !suffixes.is_empty() {
                    dns_rules.push(json!({
                        "domain_suffix": suffixes,
                        "query_type": ["A"],
                        "action": "route",
                        "server": "virtual",
                        "rewrite_ttl": 5
                    }));
                }
                let mut rule = matcher.clone();
                rule.insert("query_type".into(), json!(["AAAA", "HTTPS", "SVCB"]));
                rule.insert("action".into(), json!("predefined"));
                dns_rules.push(Value::Object(rule));
            }
            "direct" => {
                let mut rule = matcher;
                rule.insert("action".into(), json!("route"));
                rule.insert("server".into(), json!("upstream"));
                dns_rules.push(Value::Object(rule));
            }
            "block" => {
                let mut rule = matcher;
                rule.insert("action".into(), json!("predefined"));
                rule.insert("rcode".into(), json!("NXDOMAIN"));
                dns_rules.push(Value::Object(rule));
            }
            _ => {
                return Err(SmartDnsCompilerError::InvalidInput(
                    "invalid Smart DNS rule action".into(),
                ))
            }
        }
        for name in names {
            exact.entry(name).or_insert((index, action.into()));
        }
        for name in suffixes {
            suffix.entry(name).or_insert((index, action.into()));
        }
    }

    let mut site_names = exact
        .keys()
        .chain(suffix.keys())
        .cloned()
        .collect::<Vec<_>>();
    site_names.sort();
    site_names.dedup();
    for name in site_names {
        let labels = name.split('.').collect::<Vec<_>>();
        let mut matches = Vec::new();
        for start in 0..labels.len() {
            if let Some(value) = suffix.get(&labels[start..].join(".")) {
                matches.push(value);
            }
        }
        if let Some(value) = exact.get(&name) {
            matches.push(value);
        }
        if matches.iter().min().map(|(_, action)| action.as_str()) == Some("proxy")
            && !name
                .chars()
                .all(|character| character.is_ascii_digit() || character == '.')
        {
            sites.push(json!({
                "inbound": ["sites"],
                "domain": [name],
                "action": "route-options",
                "override_address": name
            }));
        }
    }
    Ok((dns_rules, sites))
}

pub(super) fn string_list(value: &Value) -> Result<Vec<String>, SmartDnsCompilerError> {
    let values = value
        .as_array()
        .ok_or_else(|| SmartDnsCompilerError::InvalidInput("invalid Smart DNS domains".into()))?;
    values
        .iter()
        .map(|value| {
            let name = value.as_str().ok_or_else(|| {
                SmartDnsCompilerError::InvalidInput("invalid Smart DNS domain".into())
            })?;
            if name.is_empty()
                || name.len() > 253
                || !name.chars().all(|character| {
                    character.is_ascii_lowercase()
                        || character.is_ascii_digit()
                        || ".-".contains(character)
                })
            {
                return Err(SmartDnsCompilerError::InvalidInput(
                    "invalid Smart DNS domain".into(),
                ));
            }
            Ok(name.to_owned())
        })
        .collect()
}

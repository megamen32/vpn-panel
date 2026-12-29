use super::*;
fn vless(tag: &str, address: &str, port: V, id: &str, flow: Option<&str>, stream: V) -> V {
    let mut user = json!({"id":id,"encryption":"none"});
    if let Some(f) = flow {
        user["flow"] = json!(f)
    }
    json!({"tag":tag,"protocol":"vless","settings":{"vnext":[{"address":address,"port":port,"users":[user]}]},"streamSettings":stream})
}
fn de(c: &V, d: &V) -> Vec<V> {
    let name = s(c, "de_server_name", s(c, "de_address", s(d, "de_host", "")));
    let addr = s(c, "de_connect_address", s(&d["addresses"], name, name));
    let fp = s(c, "de_fingerprint", s(d, "fingerprint", ""));
    let id = s(c, "relay_uuid", "");
    vec![
        vless(
            "to-de-httpupgrade",
            addr,
            json!(443),
            id,
            None,
            json!({"network":"httpupgrade","security":"tls","tlsSettings":{"serverName":name,"fingerprint":fp},"httpupgradeSettings":{"host":s(c,"de_hup_host",name),"path":s(c,"de_hup_path",s(c,"de_path","/hup"))}}),
        ),
        vless(
            "to-de-ws",
            addr,
            json!(443),
            id,
            None,
            json!({"network":"ws","security":"tls","tlsSettings":{"serverName":name,"fingerprint":fp,"alpn":["http/1.1"]},"wsSettings":{"path":s(c,"de_ws_path","/direct-ws"),"host":name}}),
        ),
        vless(
            "to-de-reality-firefox",
            addr,
            num(c, "de_reality_port", 443),
            id,
            Some(s(c, "relay_flow", s(d, "flow", ""))),
            json!({"network":"tcp","security":"reality","realitySettings":{"serverName":s(c,"de_sni",s(d,"sni","")),"fingerprint":"firefox","publicKey":s(c,"de_public_key",""),"shortId":s(c,"de_short_id","")}}),
        ),
    ]
}
fn cdn(c: &V, d: &V) -> V {
    let addr = s(c, "us_cdn2_address", s(d, "us_cdn2_host", ""));
    vless(
        "to-us-cdn2",
        addr,
        json!(443),
        s(c, "us_relay_uuid", s(c, "relay_uuid", "")),
        None,
        json!({"network":"ws","security":"tls","tlsSettings":{"serverName":s(c,"us_address",s(d,"us_host","")),"fingerprint":s(c,"us_cdn_fingerprint","ios"),"alpn":["http/1.1"]},"wsSettings":{"path":s(c,"us_cdn2_path","/cdn2-ws"),"host":addr}}),
    )
}
fn fi(c: &V, d: &V, addr: &str) -> Option<V> {
    let id = s(c, "fi_relay_uuid", "");
    let pk = s(c, "fi_public_key", "");
    let sid = s(c, "fi_short_id", "");
    if [id, pk, sid, addr].contains(&"") {
        return None;
    }
    Some(vless(
        "to-fi-reality",
        addr,
        num(c, "fi_port", 443),
        id,
        Some(s(c, "fi_flow", s(d, "flow", ""))),
        json!({"network":"tcp","security":"reality","realitySettings":{"serverName":s(c,"fi_sni","www.google.com"),"fingerprint":s(c,"fi_fingerprint",s(d,"fingerprint","")),"publicKey":pk,"shortId":sid}}),
    ))
}
fn hy(c: &V, d: &V, r: &str) -> Result<V, String> {
    let auth = s(c, &format!("{r}_hysteria_auth"), "");
    if auth.is_empty() {
        return Err(format!("{r} HY2 auth is required"));
    }
    let addr = s(
        c,
        &format!("{r}_connect_address"),
        s(c, &format!("{r}_address"), ""),
    );
    if addr.is_empty() {
        return Err(format!("{r} HY2 address is required"));
    }
    let name = s(
        c,
        &format!("{r}_hysteria_sni"),
        s(d, &format!("{r}_host"), ""),
    );
    Ok(
        json!({"tag":format!("to-{r}-hysteria2"),"protocol":"hysteria","settings":{"version":2,"address":addr,"port":num(c,&format!("{r}_hysteria_port"),24443)},"streamSettings":{"network":"hysteria","security":"tls","tlsSettings":{"serverName":name,"alpn":["h3"]},"hysteriaSettings":{"version":2,"auth":auth}}}),
    )
}
fn socks(tag: &str, addr: &str, port: u16) -> V {
    json!({"tag":tag,"protocol":"socks","settings":{"servers":[{"address":addr,"port":port}]}})
}
fn port(v: &V, label: &str) -> Result<u16, String> {
    let raw = v
        .as_str()
        .map(String::from)
        .unwrap_or_else(|| v.to_string());
    raw.parse::<u16>()
        .ok()
        .filter(|n| *n > 0 && !raw.starts_with('+'))
        .ok_or_else(|| format!("{label} port must be an integer from 1 to 65535"))
}
fn tail<'a>(c: &'a V, r: &str) -> Result<Option<&'a str>, String> {
    let k = format!("{r}_tailscale_address");
    let Some(v) = c.get(&k).filter(|v| *v != "") else {
        return Ok(None);
    };
    let addr = v.as_str().unwrap_or("");
    let octets: Vec<_> = addr.split('.').collect();
    if octets.len() != 4
        || octets
            .iter()
            .any(|o| o.is_empty() || o.len() > 3 || !o.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(format!("{k} must be a valid Tailscale IPv4 address"));
    }
    if octets.iter().any(|o| o.len() > 1 && o.starts_with('0')) {
        return Err(format!("{k} must be canonical Tailscale IPv4"));
    }
    if !addr
        .parse::<std::net::Ipv4Addr>()
        .is_ok_and(|ip| matches!(ip.octets(), [100, 64..=127, _, _]))
    {
        return Err(format!("{k} must be within Tailscale IPv4 100.64.0.0/10"));
    }
    Ok(Some(addr))
}
fn balance(region: &str, tags: &[&str], fallback: Option<&str>) -> V {
    let mut b = json!({"tag":format!("{region}-auto"),"selector":tags});
    if let Some(tag) = fallback {
        b["fallbackTag"] = json!(tag)
    }
    b["strategy"] = json!({"type":"leastPing"});
    b
}
#[derive(Default)]
struct Policy {
    geo: bool,
    proxy: bool,
    ai: bool,
    udp: bool,
    socks: bool,
}
fn rules(tag: &str, target: &str, p: &Policy) -> Vec<V> {
    let smart = tag.contains("smart");
    let us = tag.contains("-us-");
    let region = if us {
        "us"
    } else if tag.starts_with("fi-") {
        "fi"
    } else {
        "de"
    };
    let rule = |net: &str, to: &str| {
        let mut v = json!({"type":"field","inboundTag":[tag],"network":net});
        v[if to.starts_with("to-") || to.starts_with("smart-") {
            "outboundTag"
        } else {
            "balancerTag"
        }] = json!(to);
        v
    };
    let mut end = if us && (p.socks || smart && p.proxy) {
        let tcp = if smart && p.proxy {
            "to-us-proxy5-auto"
        } else if smart && p.ai {
            "smart-us-socks-via-aivpn"
        } else {
            "to-us-socks-via-fi"
        };
        let mut t = rule("tcp", target);
        if smart && p.proxy {
            t = rule("tcp", tcp)
        } else {
            t["outboundTag"] = json!(tcp)
        }
        let mut u = rule("udp", target);
        if smart && p.ai && p.udp {
            u["outboundTag"] = json!("smart-us-cdn2-via-aivpn")
        }
        vec![t, u]
    } else {
        vec![rule(
            "tcp,udp",
            if smart && !us && p.ai {
                "smart-de-httpupgrade-via-aivpn"
            } else {
                target
            },
        )]
    };
    if p.geo {
        end.insert(0, rule("tcp", &format!("to-{region}-geo-auto")))
    }
    if !smart {
        return end;
    }
    let mut speed = json!({"type":"field","inboundTag":[tag],"network":"tcp","port":"443","domain":["full:speed.cloudflare.com"]});
    let key = if end[0].get("outboundTag").is_some() {
        "outboundTag"
    } else {
        "balancerTag"
    };
    speed[key] = end[0][key].clone();
    let mut result = vec![speed];
    for (key, value) in [
        ("ip", "geoip:private"),
        ("domain", "geosite:ru-inside"),
        ("ip", "geoip:ru"),
    ] {
        result.push(
            json!({"type":"field","inboundTag":[tag],(key):[value],"outboundTag":"direct-ru"}),
        )
    }
    result.extend(end);
    result
}
fn check_loop(secure: &V, f: &V) -> Result<(), String> {
    let dest = &f["settings"]["vnext"][0];
    let norm = |a: &str| a.trim_end_matches('.').to_lowercase();
    for n in secure["nodes"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|n| n["id"] == "fi-helsinki-relay")
    {
        if norm(s(dest, "address", "")) == norm(s(n, "address", ""))
            && dest["port"] == n["port"]
            && norm(s(&f["streamSettings"]["realitySettings"], "serverName", ""))
                == norm(s(n, "sni", s(&secure["defaults"], "sni", "")))
        {
            return Err("FI exit points to its own public relay ingress".into());
        }
    }
    Ok(())
}
fn special<'a>(c: &'a V, tag: &str) -> Result<&'a V, String> {
    match tag {
        "fi-helsinki-relay" if !c["fi_test_client"].is_null() => {
            let x = &c["fi_test_client"];
            if s(x, "id", "").is_empty() || x["email"] != "pilot-s21-fi" {
                return Err("Invalid FI QA client".into());
            }
            Ok(x)
        }
        "smart-us-relay" if !c["telegram_proxy5_client"].is_null() => {
            let x = &c["telegram_proxy5_client"];
            if s(x, "id", "").is_empty()
                || x["email"] != "telegram-proxy5"
                || x["flow"] != "xtls-rprx-vision"
            {
                return Err("Invalid Telegram Proxy5 client".into());
            }
            Ok(x)
        }
        _ => Ok(&V::Null),
    }
}
/// A relay or a certificate without a name would only fail on the server.
pub(super) fn complete(doc: V) -> Result<V, String> {
    let list = |key: &str| doc[key].as_array().into_iter().flatten();
    let nameless = list("outbounds").any(|o| {
        [
            &o["settings"]["vnext"][0]["address"],
            &o["settings"]["address"],
            &o["streamSettings"]["tlsSettings"]["serverName"],
        ]
        .into_iter()
        .any(|v| v == "")
    });
    let uncertified = list("inbounds").any(|i| {
        s(
            &i["streamSettings"]["tlsSettings"]["certificates"][0],
            "certificateFile",
            "",
        )
        .contains("/live//")
    });
    if nameless || uncertified {
        return Err("an exit has no name in the secure or infrastructure config".into());
    }
    Ok(doc)
}
pub(super) fn generate(secure: &V, id: &str, rows: &V) -> Result<V, String> {
    render(secure, id, rows).and_then(complete)
}
fn render(secure: &V, id: &str, rows: &V) -> Result<V, String> {
    let d = &secure["defaults"];
    let cfg = &secure["server_configs"];
    let c = &merged(cfg, id);
    let mut out = de(c, d);
    let mut de_tags = vec!["to-de-httpupgrade", "to-de-ws", "to-de-reality-firefox"];
    let mut probes = de_tags.clone();
    let mut balances = vec![];
    let mut smart = vec![];
    let mut policy = Policy::default();
    let mut inputs = vec![];
    if id != "regional-relays" {
        if id != "ru-smart" {
            inputs.push((
                "ru-full-relay",
                num(
                    c,
                    if id == "ru-full" {
                        "listen_port"
                    } else {
                        "full_listen_port"
                    },
                    23444,
                ),
                "de-auto",
            ))
        }
        if id != "ru-full" {
            inputs.push((
                "ru-smart-relay",
                num(
                    c,
                    if id == "ru-smart" {
                        "listen_port"
                    } else {
                        "smart_listen_port"
                    },
                    23445,
                ),
                "de-auto",
            ))
        }
        balances.push(balance("de", &de_tags, None));
    } else {
        let flags = &cfg[id];
        for key in [
            "smart_aivpn_enabled",
            "smart_aivpn_us_udp",
            "proxy5_us_auto_enabled",
            "tailscale_autoheal_enabled",
            "geo_auto_enabled",
        ] {
            if flags.get(key).is_some_and(|v| !v.is_boolean()) {
                return Err(format!("regional-relays.{key} must be a boolean"));
            }
        }
        let mut fin = if c["fi_transport"] == "hysteria2" {
            Some(hy(c, d, "fi")?)
        } else {
            fi(c, d, s(c, "fi_connect_address", s(c, "fi_address", "")))
        };
        if let Some(f) = &fin {
            if f["protocol"] == "vless" {
                check_loop(secure, f)?
            }
        }
        let dialer = if let Some(v) = c.get("fi_tcp_dialer_socks_port").filter(|v| *v != "") {
            let n = port(v, "FI TCP dialer SOCKS")?;
            let f = fin
                .as_mut()
                .filter(|f| f["protocol"] == "vless")
                .ok_or("FI TCP dialer requires a VLESS Reality outbound")?;
            f["streamSettings"]["sockopt"] = json!({"dialerProxy":"to-fi-ssh-dialer"});
            Some(socks("to-fi-ssh-dialer", "127.0.0.1", n))
        } else {
            None
        };
        let hysteria = c["us_transport"] == "hysteria2";
        let us = if hysteria { hy(c, d, "us")? } else { cdn(c, d) };
        let (dt, ft, ut) = if flags["tailscale_autoheal_enabled"] == true {
            let t = (tail(c, "de")?, tail(c, "fi")?, tail(c, "us")?);
            if t == (None, None, None) {
                return Err(
                    "Tailscale autoheal needs at least one configured tailnet address".into(),
                );
            }
            t
        } else {
            (None, None, None)
        };
        let fi_tag = if c["fi_transport"] == "hysteria2" {
            "to-fi-hysteria2"
        } else {
            "to-fi-reality"
        };
        let via = if let Some(v) = c.get("us_tcp_socks_address").filter(|v| *v != "") {
            let host = v.as_str().unwrap_or("").trim();
            if host.is_empty() || host.contains(char::is_whitespace) {
                return Err("US TCP SOCKS address must be a non-empty host".into());
            }
            if fin.is_none() || !hysteria {
                return Err("US TCP SOCKS requires a FIN outbound and US HY2".into());
            }
            let n = c
                .get("us_tcp_socks_port")
                .map(|v| port(v, "US TCP SOCKS"))
                .transpose()?
                .unwrap_or(1085);
            let mut v = socks("to-us-socks-via-fi", host, n);
            v["streamSettings"] =
                json!({"network":"tcp","security":"none","sockopt":{"dialerProxy":fi_tag}});
            Some(v)
        } else {
            None
        };
        let target = if hysteria && ut.is_none() {
            "to-us-hysteria2"
        } else {
            "us-auto"
        };
        inputs.extend([
            (
                "full-de-relay",
                num(c, "full_de_listen_port", 23444),
                "de-auto",
            ),
            (
                "smart-de-relay",
                num(c, "smart_de_listen_port", 23445),
                "de-auto",
            ),
            (
                "full-us-relay",
                num(c, "full_us_listen_port", 23446),
                target,
            ),
            (
                "smart-us-relay",
                num(c, "smart_us_listen_port", 23447),
                target,
            ),
        ]);
        if fin.is_some() {
            inputs.push((
                "fi-helsinki-relay",
                num(c, "fi_listen_port", 23448),
                if ft.is_some() { "fi-auto" } else { fi_tag },
            ))
        }
        out.push(us.clone());
        out.extend(fin.clone());
        out.extend(dialer);
        out.extend(via.clone());
        let us_tag = if hysteria {
            "to-us-hysteria2"
        } else {
            "to-us-cdn2"
        };
        if !hysteria || ut.is_some() {
            probes.push(us_tag)
        }
        let fallback = if let Some(addr) = dt {
            let tag = "to-de-httpupgrade-tailnet";
            let mut v = out[0].clone();
            v["tag"] = json!(tag);
            v["settings"]["vnext"][0]["address"] = json!(addr);
            out.push(v);
            probes.push(tag);
            de_tags.push(tag);
            tag
        } else {
            "to-de-httpupgrade"
        };
        balances.push(balance("de", &de_tags, Some(fallback)));
        if let Some(addr) = ft {
            let tag = "to-fi-reality-tailnet";
            let mut v = fi(c, d, addr)
                .filter(|_| fin.is_some())
                .ok_or("FI Reality credentials are required for tailnet fallback")?;
            v["tag"] = json!(tag);
            out.push(v);
            probes.extend([tag, fi_tag]);
            balances.push(balance("fi", &[fi_tag, tag], Some(tag)));
        }
        if let Some(addr) = ut {
            let tag = if hysteria {
                "to-us-hysteria2-tailnet"
            } else {
                "to-us-cdn2-tailnet"
            };
            let mut v = us;
            v["tag"] = json!(tag);
            if hysteria {
                v["settings"]["address"] = json!(addr)
            } else {
                v["settings"]["vnext"][0]["address"] = json!(addr)
            }
            out.push(v);
            probes.push(tag);
            balances.push(balance("us", &[us_tag, tag], Some(tag)))
        } else if !hysteria {
            balances.push(balance("us", &[us_tag], Some(us_tag)))
        }
        policy = Policy {
            geo: flags["geo_auto_enabled"] == true,
            proxy: flags["proxy5_us_auto_enabled"] == true,
            ai: flags["smart_aivpn_enabled"] == true,
            udp: flags["smart_aivpn_us_udp"] == true,
            socks: via.is_some(),
        };
        if policy.geo {
            for (r, n) in [("us", 21180), ("de", 21184), ("fi", 21186)] {
                smart.push(socks(&format!("to-{r}-geo-auto"), "127.0.0.1", n))
            }
        }
        if policy.proxy {
            smart.push(socks("to-us-proxy5-auto", "127.0.0.1", 21180))
        }
        if policy.ai {
            let via = via.ok_or("Smart AIVPN requires the existing US TCP SOCKS route")?;
            smart.push(socks("to-fi-aivpn", "127.0.0.1", 21080));
            let proxy = |mut v: V, t: &str| {
                v["tag"] = json!(t);
                v["streamSettings"]["sockopt"]["dialerProxy"] = json!("to-fi-aivpn");
                v
            };
            smart.push(proxy(out[0].clone(), "smart-de-httpupgrade-via-aivpn"));
            smart.push(proxy(via, "smart-us-socks-via-aivpn"));
            if policy.udp {
                smart.push(proxy(cdn(c, d), "smart-us-cdn2-via-aivpn"))
            }
        }
    }
    out.extend([
        json!({"tag":"direct-ru","protocol":"freedom"}),
        json!({"tag":"block","protocol":"blackhole"}),
    ]);
    out.extend(smart);
    let mut inbound = vec![];
    let mut routing = vec![];
    for (tag, port, target) in inputs {
        inbound.push(reality(c, d, tag, port, &rows[tag], special(c, tag)?));
        routing.extend(rules(tag, target, &policy))
    }
    Ok(
        json!({"log":{"loglevel":"warning"},"inbounds":inbound,"outbounds":out,"routing":{"domainStrategy":d["domain_strategy"],"balancers":balances,"rules":routing},"observatory":{"subjectSelector":probes,"probeUrl":"https://www.gstatic.com/generate_204","probeInterval":"30s"}}),
    )
}

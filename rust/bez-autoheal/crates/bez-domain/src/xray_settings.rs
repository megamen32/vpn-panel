//! The words in which the engine of today reads a server.
//!
//! The panel, the subscriptions and the saved files keep a server in a list of
//! one, `vnext` or `servers`, with the person inside it. Xray 26.12 reads only
//! the flat form, and versions before it read both. So the saved files stay as
//! they are, also for a return to an earlier version, and the engine is given a
//! copy that went through here.
use crate::reserve::without_sing_box;
use serde_json::{json, Map, Value};
use std::net::Ipv4Addr;

/// The same settings in the form that the engine reads.
pub fn for_engine(mut config: Value) -> Value {
    if let Some(outbounds) = config.get_mut("outbounds").and_then(Value::as_array_mut) {
        *outbounds = std::mem::take(outbounds)
            .into_iter()
            .flat_map(|outbound| allowed(flat(without_sing_box(outbound))))
            .collect();
    }
    config
}

/// A server without encryption, as some subscriptions have, is refused by Xray
/// 26.12 together with the whole configuration, unless it is on this computer.
/// So it is named by an address of this computer, and a second outbound leads
/// from there to the real one. Sites keep their own encryption on that way.
fn allowed(mut outbound: Value) -> Vec<Value> {
    if !is_open(&outbound) {
        return vec![outbound];
    }
    let settings = &outbound["settings"];
    let (Some(host), Some(port)) = (settings["address"].as_str(), settings["port"].as_u64()) else {
        return vec![outbound];
    };
    let host = host.to_owned();
    // The name does not begin with the tag: a balancer takes every outbound
    // whose name begins with its word.
    let tag = outbound["tag"].as_str().unwrap_or_default();
    let name = format!("bez-open-way-{tag}-{port}");
    let target = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    outbound["settings"]["address"] = json!("127.0.0.1");
    let stream = &mut outbound["streamSettings"];
    keep_host(stream, &host);
    let sockopt = std::mem::replace(&mut stream["sockopt"], json!({"dialerProxy": name}));
    let way = json!({"tag": name, "protocol": "freedom", "settings": {"redirect": target},
        "streamSettings": {"sockopt": if sockopt.is_null() { json!({}) } else { sockopt }}});
    vec![outbound, way]
}
fn is_open(outbound: &Value) -> bool {
    let nothing = |value: &Value| matches!(value.as_str(), None | Some("" | "none"));
    let settings = &outbound["settings"];
    nothing(&outbound["streamSettings"]["security"])
        && match outbound["protocol"].as_str() {
            Some("vless") => nothing(&settings["encryption"]),
            Some("trojan") => true,
            _ => false,
        }
        && settings["address"]
            .as_str()
            .and_then(|address| address.parse::<Ipv4Addr>().ok())
            .is_none_or(|address| !address.is_loopback() && !address.is_private())
}
/// Without a name of its own the transport tells the server the address, which
/// is another one now.
fn keep_host(stream: &mut Value, host: &str) {
    let place = match stream["network"].as_str() {
        Some("ws" | "websocket") => "wsSettings",
        Some("httpupgrade") => "httpupgradeSettings",
        Some("xhttp") => "xhttpSettings",
        Some("splithttp") => "splithttpSettings",
        _ => return,
    };
    let settings = &mut stream[place];
    let named = |value: &Value| value.as_str().is_some_and(|name| !name.is_empty());
    if !named(&settings["host"]) && !named(&settings["headers"]["Host"]) {
        settings["host"] = json!(host);
    }
}

/// One outbound with the address and the person side by side.
pub fn flat(mut outbound: Value) -> Value {
    if let Some(Value::Object(settings)) = outbound.get_mut("settings") {
        for list in ["vnext", "servers"] {
            if let Some(server) = settings.remove(list).and_then(first) {
                settings.extend(with_person(server));
            }
        }
    }
    if let Some(before) = through(&mut outbound) {
        let way = &mut outbound["streamSettings"]["sockopt"]["dialerProxy"];
        if way.is_null() {
            *way = before;
        }
    }
    outbound
}

fn first(list: Value) -> Option<Map<String, Value>> {
    match list {
        Value::Array(servers) => match servers.into_iter().next()? {
            Value::Object(server) => Some(server),
            _ => None,
        },
        _ => None,
    }
}
fn with_person(mut server: Map<String, Value>) -> Map<String, Value> {
    if let Some(person) = server.remove("users").and_then(first) {
        server.extend(person);
    }
    server
}
/// The outbound that this one goes through, in the form of earlier versions.
fn through(outbound: &mut Value) -> Option<Value> {
    let mut settings = outbound.as_object_mut()?.remove("proxySettings")?;
    settings
        .get_mut("tag")
        .map(Value::take)
        .filter(|tag| tag != &json!(""))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Protects: a server is reached with the same address and the same key.
    #[test]
    fn the_server_and_the_person_stand_side_by_side() {
        let vless = json!({"tag":"a","protocol":"vless","settings":{"vnext":[{"address":"one.example","port":443,
            "users":[{"id":"key","encryption":"none","flow":"xtls-rprx-vision"}]}]},"streamSettings":{"network":"tcp"}});
        assert_eq!(
            flat(vless),
            json!({"tag":"a","protocol":"vless","settings":{"address":"one.example","port":443,"id":"key",
                "encryption":"none","flow":"xtls-rprx-vision"},"streamSettings":{"network":"tcp"}})
        );
        let socks = json!({"protocol":"socks","settings":{"servers":[{"address":"127.0.0.1","port":1080,
            "users":[{"user":"me","pass":"word"}]}]}});
        assert_eq!(
            flat(socks)["settings"],
            json!({"address":"127.0.0.1","port":1080,"user":"me","pass":"word"})
        );
    }

    #[test]
    fn what_is_flat_already_stays_the_same() {
        let config = json!({"outbounds":[
            {"protocol":"trojan","settings":{"address":"one.example","port":443,"password":"word"},"streamSettings":{"security":"tls"}},
            {"protocol":"freedom","tag":"direct"},
            {"protocol":"blackhole","settings":{}}
        ],"routing":{"rules":[]}});
        assert_eq!(for_engine(config.clone()), config);
        assert_eq!(for_engine(json!({"log":{}})), json!({"log":{}}));
    }

    #[test]
    fn a_server_behind_another_stays_behind_it() {
        let outbound = flat(json!({"protocol":"freedom","proxySettings":{"tag":"front"}}));
        assert!(outbound.get("proxySettings").is_none());
        assert_eq!(
            outbound["streamSettings"]["sockopt"]["dialerProxy"],
            "front"
        );
    }

    // Protects: one server without encryption does not leave the person without
    // the whole engine, goes to the same place and by the same network card.
    #[test]
    fn an_open_server_gets_a_way_that_the_engine_allows() {
        let open = |address: &str| {
            json!({"tag":"a","protocol":"vless",
            "settings":{"address":address,"port":8080,"id":"key","encryption":"none"},
            "streamSettings":{"network":"ws","wsSettings":{"path":"/"},"sockopt":{"interface":"eth0"}}})
        };
        let config = for_engine(json!({"outbounds":[open("one.example"), {"tag":"b"}]}));
        assert_eq!(
            config["outbounds"],
            json!([
                {"tag":"a","protocol":"vless",
                    "settings":{"address":"127.0.0.1","port":8080,"id":"key","encryption":"none"},
                    "streamSettings":{"network":"ws","wsSettings":{"path":"/","host":"one.example"},
                        "sockopt":{"dialerProxy":"bez-open-way-a-8080"}}},
                {"tag":"bez-open-way-a-8080","protocol":"freedom","settings":{"redirect":"one.example:8080"},
                    "streamSettings":{"sockopt":{"interface":"eth0"}}},
                {"tag":"b"}
            ])
        );
        assert_eq!(
            allowed(open("2001:db8::1"))[1]["settings"]["redirect"],
            "[2001:db8::1]:8080"
        );
        assert_eq!(allowed(open("127.0.0.1")), [open("127.0.0.1")]);
        let mut closed = open("one.example");
        closed["streamSettings"]["security"] = json!("tls");
        assert_eq!(allowed(closed.clone()), [closed]);
    }
}

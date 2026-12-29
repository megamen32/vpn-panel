use crate::{outbound, read, sing_box_outbound, tag, xray_outbound, Login, Security, Transport};
use base64::Engine as _;

const ID: &str = "11111111-2222-4333-8444-555555555555";

fn links() -> String {
    let vmess = base64::engine::general_purpose::STANDARD.encode(format!(
        r#"{{"v":"2","ps":"VMess","add":"vm.example.com","port":443,"id":"{ID}","aid":"0","scy":"auto","net":"ws","type":"none","host":"cdn.example.com","path":"/vm","tls":"tls","sni":"cdn.example.com"}}"#
    ));
    let ss = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode("aes-256-gcm:pa:ss/word");
    [
        format!("vless://{ID}@vl.example.com:443?type=tcp&security=reality&pbk=KEY&sid=ab12&sni=www.example.com&fp=firefox&flow=xtls-rprx-vision#%F0%9F%87%A9%F0%9F%87%AA%20VLESS"),
        format!("vmess://{vmess}"),
        "trojan://se%23cret@tr.example.com:8443?type=grpc&serviceName=svc#Trojan".into(),
        format!("ss://{ss}@ss.example.com:8388#SS"),
        "hy2://auth@hy.example.com:443,5000-6000/?obfs=salamander&obfs-password=mask&sni=hy.example.com&insecure=1#Hy2".into(),
        format!("tuic://{ID}:tuicpass@tu.example.com:443?congestion_control=bbr&alpn=h3#TUIC"),
    ]
    .join("\n")
}

/// Protects the promise that all six kinds of links are read.
#[test]
fn every_kind_of_link_is_read_as_text_and_as_base64() {
    let plain = read(&links()).unwrap();
    assert_eq!(plain.skipped, []);
    let kinds = plain
        .servers
        .iter()
        .map(|server| server.login.protocol())
        .collect::<Vec<_>>();
    assert_eq!(
        kinds,
        [
            "VLESS",
            "VMess",
            "Trojan",
            "Shadowsocks",
            "Hysteria2",
            "TUIC"
        ]
    );
    assert_eq!(plain.servers[0].name, "🇩🇪 VLESS");
    assert_eq!(
        plain.servers[2].login,
        Login::Trojan {
            password: "se#cret".into()
        }
    );
    // A colon inside the password stays in the password.
    assert_eq!(
        plain.servers[3].login,
        Login::Shadowsocks {
            method: "aes-256-gcm".into(),
            password: "pa:ss/word".into()
        }
    );
    assert_eq!(plain.servers[4].port, 443);
    let wrapped = base64::engine::general_purpose::STANDARD.encode(links());
    let lines = wrapped
        .as_bytes()
        .chunks(76)
        .map(|line| std::str::from_utf8(line).unwrap())
        .collect::<Vec<_>>()
        .join("\r\n");
    assert_eq!(read(&lines).unwrap(), plain);
}

/// Protects one server from becoming different servers in different formats.
#[test]
fn the_same_servers_come_out_of_every_format() {
    let vless = format!("vless://{ID}@vl.example.com:443?type=ws&path=%2Fws&host=cdn.example.com&security=tls&sni=cdn.example.com&fp=chrome#One");
    let clash = format!(
        "port: 7890\nproxies:\n  - name: One\n    type: vless\n    server: vl.example.com\n    port: 443\n    uuid: {ID}\n    tls: true\n    servername: cdn.example.com\n    client-fingerprint: chrome\n    network: ws\n    ws-opts:\n      path: /ws\n      headers:\n        Host: cdn.example.com\nrules:\n  - MATCH,DIRECT\n"
    );
    let sing_box = format!(
        r#"{{"outbounds":[{{"type":"selector","tag":"auto","outbounds":["One"]}},{{"type":"vless","tag":"One","server":"vl.example.com","server_port":443,"uuid":"{ID}","tls":{{"enabled":true,"server_name":"cdn.example.com","utls":{{"enabled":true,"fingerprint":"chrome"}}}},"transport":{{"type":"ws","path":"/ws","headers":{{"Host":"cdn.example.com"}}}}}},{{"type":"direct","tag":"direct"}}]}}"#
    );
    let xray = format!(
        r#"[{{"remarks":"One","outbounds":[{{"tag":"proxy","protocol":"vless","settings":{{"vnext":[{{"address":"vl.example.com","port":443,"users":[{{"id":"{ID}","encryption":"none"}}]}}]}},"streamSettings":{{"network":"ws","security":"tls","tlsSettings":{{"serverName":"cdn.example.com","fingerprint":"chrome"}},"wsSettings":{{"path":"/ws","headers":{{"Host":"cdn.example.com"}}}}}}}},{{"tag":"direct","protocol":"freedom"}}]}}]"#
    );
    let expected = read(&vless).unwrap();
    assert_eq!(
        expected.servers[0].transport,
        Transport::WebSocket {
            path: "/ws".into(),
            host: "cdn.example.com".into()
        }
    );
    for text in [clash, sing_box, xray] {
        assert_eq!(read(&text).unwrap(), expected, "{text}");
    }
}

/// Protects short ids and passwords that look like numbers in YAML.
#[test]
fn clash_keeps_quoted_numbers_and_reads_every_protocol() {
    let text = format!(
        "proxies:\n- {{name: R, type: vless, server: a.example.com, port: 443, uuid: {ID}, tls: true, servername: s.example.com, reality-opts: {{public-key: KEY, short-id: \"0012\"}}}}\n- {{name: S, type: ss, server: b.example.com, port: 1, cipher: aes-128-gcm, password: \"0123\"}}\n- {{name: H, type: hysteria2, server: c.example.com, port: 1, password: p}}\n- {{name: T, type: tuic, server: d.example.com, port: 1, uuid: {ID}, password: p}}\n- {{name: J, type: trojan, server: e.example.com, port: 1, password: p}}\n- {{name: V, type: vmess, server: f.example.com, port: 1, uuid: {ID}, alterId: 0, cipher: auto}}\n"
    );
    let found = read(&text).unwrap();
    assert_eq!((found.servers.len(), found.skipped.len()), (6, 0));
    assert!(
        matches!(&found.servers[0].security, Security::Reality { short_id, .. } if short_id == "0012")
    );
    assert!(
        matches!(&found.servers[1].login, Login::Shadowsocks { password, .. } if password == "0123")
    );
}

/// Protects the rest of the list when one server is of no use, and the person
/// from guessing why it is missing.
#[test]
fn an_unsupported_server_is_named_and_the_others_stay() {
    let good = format!("vless://{ID}@ok.example.com:443?security=tls#Good");
    let text = [
        good.as_str(),
        "ssr://abc#Old",
        "ss://cmM0LW1kNTpw@a.example.com:1#Rc4",
        "vmess://broken#Broken",
        "vless://x@a.example.com:99999#Port",
        "trojan://p@0.0.0.0:1#Осталось 3 дня",
        "wireguard://k@a.example.com:1#WG",
    ]
    .join("\n");
    let found = read(&text).unwrap();
    assert_eq!(found.servers.len(), 1);
    let reasons = found
        .skipped
        .iter()
        .map(|item| (item.name.as_str(), item.reason.as_str()))
        .collect::<Vec<_>>();
    assert_eq!(
        reasons,
        [
            ("Old", "протокол ssr не поддерживается"),
            ("Rc4", "устаревший шифр rc4-md5 не поддерживается"),
            ("Broken", "ссылка VMess записана с ошибкой"),
            ("Port", "неверный порт"),
            ("Осталось 3 дня", "это сообщение провайдера, а не сервер"),
            ("WG", "протокол wireguard не поддерживается"),
        ]
    );
}

/// Protects the client from settings slipped into a subscription.
#[test]
fn only_known_fields_reach_the_engine() {
    let text = format!(
        r#"{{"inbounds":[{{"port":1}}],"routing":{{"rules":[]}},"outbounds":[{{"protocol":"vless","tag":"block","sendThrough":"127.0.0.1","settings":{{"vnext":[{{"address":"a.example.com","port":443,"users":[{{"id":"{ID}","encryption":"none"}}]}}]}},"streamSettings":{{"security":"tls","tlsSettings":{{"allowInsecure":true,"masterKeyLog":"/tmp/keys"}},"sockopt":{{"dialerProxy":"x"}}}}}}]}}"#
    );
    let found = read(&text).unwrap();
    let outbound = xray_outbound(&found.servers[0]).unwrap().to_string();
    for word in ["sendThrough", "allowInsecure", "masterKeyLog", "sockopt"] {
        assert!(!outbound.contains(word), "{word}");
    }
    // The tag never comes from the text: "block" and "direct" are ours.
    assert!(outbound.contains("\"tag\":\"import-"));
    assert!(found.servers[0].note.is_some());
}

/// Protects the person's chosen server and its history across a refresh.
#[test]
fn a_renamed_server_keeps_its_tag_and_doubles_are_dropped() {
    let link = |name: &str| format!("trojan://p@a.example.com:443#{name}");
    let one = read(&link("Old")).unwrap().servers.remove(0);
    let two = read(&link("New")).unwrap().servers.remove(0);
    assert_eq!(tag(&one), tag(&two));
    let both = read(&format!("{}\n{}", link("Old"), link("New"))).unwrap();
    assert_eq!(both.servers.len(), 1);
}

/// Protects the choice of the engine: each says what it cannot carry.
#[test]
fn each_engine_refuses_only_what_it_cannot_carry() {
    let found = read(&links()).unwrap().servers;
    let count = |carried: fn(&crate::Server) -> Option<serde_json::Value>| {
        found.iter().filter_map(carried).count()
    };
    assert_eq!((count(xray_outbound), count(sing_box_outbound)), (5, 6));
    // Together they carry everything.
    assert_eq!(count(outbound), 6);
    let xhttp = read(&format!(
        "vless://{ID}@a.example.com:443?type=xhttp&security=tls&mode=packet-up"
    ))
    .unwrap()
    .servers
    .remove(0);
    assert!(xray_outbound(&xhttp).is_some() && sing_box_outbound(&xhttp).is_none());
}

#[test]
fn a_page_or_an_empty_answer_is_an_error() {
    for text in ["", "<html><body>Login</body></html>", "{}", "hello", "a: b"] {
        assert!(read(text).is_err(), "{text}");
    }
}

/// Protects WebSocket servers behind a web server that also speaks HTTP/2.
#[test]
fn an_upgrade_over_tls_never_offers_http2_by_itself() {
    let alpn = |query: &str| {
        let link = format!("vless://{ID}@a.example.com:443?security=tls&{query}");
        match read(&link).unwrap().servers.remove(0).security {
            Security::Tls { alpn, .. } => alpn,
            _ => panic!("TLS expected"),
        }
    };
    assert_eq!(alpn("type=ws"), ["http/1.1"]);
    assert_eq!(alpn("type=httpupgrade"), ["http/1.1"]);
    assert_eq!(alpn("type=ws&alpn=h2"), ["h2"]);
    assert!(alpn("type=grpc").is_empty());
}

/// Protects profiles that mix the two notations, and passwords with spaces.
#[test]
fn a_profile_is_recognized_by_its_content_and_keeps_spaces() {
    let proxy =
        r#"{"name":"T","type":"trojan","server":"a.example.com","port":443,"password":" p "}"#;
    for text in [
        format!(r#"{{"proxies":[{proxy}]}}"#),
        "{proxies: [{name: T, type: trojan, server: a.example.com, port: 443, password: ' p '}]}"
            .to_owned(),
        "outbounds:\n- {type: trojan, tag: T, server: a.example.com, server_port: 443, password: ' p ', tls: {enabled: true}}"
            .to_owned(),
    ] {
        let found = read(&text).unwrap();
        assert!(
            matches!(&found.servers[0].login, Login::Trojan { password } if password == " p "),
            "{text}"
        );
    }
}

/// Protects servers with VLESS encryption, and the tags of all the others: a
/// new field must not make a person's chosen server a stranger.
#[test]
fn vless_encryption_reaches_the_engine_and_leaves_old_tags_alone() {
    let read_one = |query: &str| {
        let link = format!("vless://{ID}@a.example.com:443?type=tcp{query}#E");
        read(&link).unwrap()
    };
    let value = "mlkem768x25519plus.native.0rtt.a-Key_1";
    let user = |found: &crate::Imported| {
        xray_outbound(&found.servers[0]).unwrap()["settings"]["vnext"][0]["users"][0].clone()
    };
    let with = read_one(&format!("&encryption={value}"));
    let without = read_one("&encryption=none");
    assert_eq!(user(&with)["encryption"], value);
    assert_eq!(user(&without)["encryption"], "none");
    assert_eq!(tag(&without.servers[0]), "import-682b833373e7aaac");
    assert_ne!(tag(&with.servers[0]), tag(&without.servers[0]));
    assert!(sing_box_outbound(&with.servers[0]).is_none());
    assert_eq!(read_one("&encryption=other").skipped.len(), 1);
}

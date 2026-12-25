use bez_panel_server::{
    presentation_smart_dns_allowlist::{
        allowlist_html, classify, detected_ip, Input, Scope, Status,
    },
    smart_dns_allowlist_contract::parse_snapshot,
};
use serde_json::{json, Value};
#[test]
fn actual_node_whole_allowlist_html() {
    let root: Value =
        serde_json::from_str(include_str!("fixtures/allowlist-page-oracle.json")).unwrap();
    let times = root["times"].as_array().unwrap();
    for c in root["cases"].as_array().unwrap() {
        let input = &c["input"];
        let snapshot=parse_snapshot(&json!({"ok":true,"now":input["serverNow"],"ttlMs":input["ttlMs"],"allowed":input["entries"]}),100).unwrap();
        let status = match input["status"].as_str() {
            None => Status::None,
            Some("ok") => Status::Ok(input["message"].as_str().unwrap()),
            Some("error") => Status::Error(input["message"].as_str().unwrap()),
            _ => panic!("fixture"),
        };
        let actual = allowlist_html(
            Input {
                status,
                detected_ip: input["detectedIp"].as_str().unwrap(),
                entries: &snapshot.allowed,
                ttl_ms: snapshot.ttl_ms,
                server_now: snapshot.now,
                owner_base: input["panelBaseUrl"].as_str().unwrap(),
            },
            |ms| {
                times
                    .iter()
                    .find(|t| t[0].as_i64() == Some(ms))
                    .unwrap_or_else(|| panic!("missing time {ms}"))[1]
                    .as_str()
                    .unwrap()
                    .to_owned()
            },
        );
        let expected = c["expected"].as_str().unwrap();
        if actual != expected {
            let i = actual
                .as_bytes()
                .iter()
                .zip(expected.as_bytes())
                .position(|(a, b)| a != b)
                .unwrap_or(actual.len().min(expected.len()));
            panic!(
                "{} at {}: actual {} expected {}",
                c["name"],
                i,
                String::from_utf8_lossy(
                    &actual.as_bytes()[i.saturating_sub(40)..actual.len().min(i + 180)]
                ),
                String::from_utf8_lossy(
                    &expected.as_bytes()[i.saturating_sub(40)..expected.len().min(i + 180)]
                )
            )
        }
    }
    for c in root["headers"].as_array().unwrap() {
        let r = &c["request"];
        assert_eq!(
            detected_ip(
                r["ip"].as_str().unwrap(),
                r["headers"]["x-forwarded-for"].as_str(),
                r["headers"]["x-real-ip"].as_str(),
                true
            ),
            c["expected"].as_str().unwrap()
        )
    }
    for c in root["scopes"].as_array().unwrap() {
        assert_eq!(
            format!("{:?}", classify(c["ip"].as_str().unwrap())).to_lowercase(),
            c["expected"].as_str().unwrap()
        )
    }
    assert_eq!(
        detected_ip("127.0.0.1", Some("8.8.8.8"), None, false),
        "127.0.0.1"
    );
    assert_eq!(classify("not:ip"), Scope::Invalid);
}
#[cfg(all(target_os = "linux", feature = "subscription-pg-sqlx"))]
#[test]
fn actual_node_local_minute_timezone() {
    use bez_panel_server::geo_auto_moscow::{format_utc_minute, load_system_moscow};
    let root: Value =
        serde_json::from_str(include_str!("fixtures/allowlist-page-oracle.json")).unwrap();
    let zone = load_system_moscow().unwrap();
    for t in root["times"].as_array().unwrap() {
        assert_eq!(
            format_utc_minute(t[0].as_i64().unwrap()),
            t[1].as_str().unwrap()
        )
    }
    for t in root["moscowTimes"].as_array().unwrap() {
        assert_eq!(
            zone.format_local_minute(t[0].as_i64().unwrap()),
            t[1].as_str().unwrap()
        )
    }
}

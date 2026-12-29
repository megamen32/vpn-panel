use super::*;
#[test]
fn traffic_keeps_first_order_and_last_counter() {
    let data = r#"{"stat":[
            {"name":"user>>>z>>>traffic>>>uplink","value":"1"},
            {"name":"user>>>a>>>traffic>>>downlink"},
            {"name":"inbound>>>api>>>traffic>>>uplink","value":33},
            {"name":"user>>>z>>>traffic>>>uplink","value":"42bytes"}
        ]}"#;
    assert_eq!(
        serde_json::to_value(users(data).unwrap()).unwrap(),
        serde_json::json!([
            {"email":"z","uplink_bytes":42,"downlink_bytes":0,"online":false},
            {"email":"a","uplink_bytes":0,"downlink_bytes":0,"online":false}
        ])
    );
}
#[test]
fn stats_bad_json_and_missing_names_differ() {
    assert!(users("oops").unwrap().is_empty());
    assert!(users(r#"{"stat":[{}]}"#).is_err());
    assert_eq!(
        inbounds(r#"{"stat":[{"name":"inbound>>>a>>>b>>>traffic>>>downlink","value":"0x10"}]}"#)
            .unwrap()[0]
            .downlink_bytes,
        16
    );
}

#[test]
fn log_fallback_and_bounds() {
    let entries = logs("  12:00 host xray[32]:   hello  there\n\nraw line\n");
    assert_eq!(entries[0].timestamp, "12:00");
    assert_eq!(entries[0].message, "hello  there");
    assert_eq!(entries[1].timestamp, "");
    assert_eq!(entries[1].message, "raw line");
    assert_eq!(
        ["", "-1", "501", "3tail", "oops", "0x20"].map(count),
        ["50", "1", "500", "3", "NaN", "32"]
    );
}

#[test]
fn active_and_stopped() {
    assert_eq!(process_id("MainPID=4\nActiveState=inactive"), None);
    assert_eq!(process_id("MainPID=0\nActiveState=active"), Some(0));
    let s = parse_status(true, Some(12), " 1536 00:11 1-01:20");
    assert_eq!(
        (s.memory_mb, s.cpu_time.as_str(), s.uptime.as_str()),
        (Some(2), "00:11", "1-01:20")
    );
}

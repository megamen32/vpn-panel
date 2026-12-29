use super::*;
use serde_json::json;
#[test]
fn list_takes_precedence_and_unknown_ids_fail() {
    let cfg = json!({"vps":{"host":"old"},"vps_list":[{"id":"a","host":"first"},{"id":"b","host":"second","port":"2200"}]});
    assert_eq!(select(&cfg, None).unwrap().host, "first");
    assert_eq!(select(&cfg, Some("")).unwrap().username, "root");
    assert_eq!(select(&cfg, Some("b")).unwrap().port, 2200);
    assert!(select(&cfg, Some("old")).is_none());
    assert_eq!(
        select(&json!({"vps":{"host":"old"}}), Some("any"))
            .unwrap()
            .port,
        22
    );
    assert!(select(&json!({}), None).is_none());
}
#[tokio::test]
async fn legacy_migration_preserves_other_config() {
    let d = tempfile::tempdir().unwrap();
    let path = d.path().join("config");
    std::fs::write(&path, r#"{"vps":{"host":"QA.net"},"other":true}"#).unwrap();
    let cfg = read_config(&path).await.unwrap();
    assert_eq!(cfg["vps_list"][0]["id"], "qa-net");
    assert_eq!(cfg["other"], true);
    assert!(select(&cfg, Some("unknown")).is_none());
}
#[test]
fn stats_defaults_and_units() {
    let stats = parse_stats(" qa \n\0\0bad\0CPU\x000.3 1\x001024 11 13\x001.2T 500M 2G 15%\x000\n")
        .unwrap();
    assert_eq!(stats["os"], "Linux");
    assert_eq!(stats["disk_total_gb"], 1.2);
    assert_eq!(stats["cpu_count"], 1);
    assert_eq!(stats["disk_use_percent"], 15);
}
#[test]
fn legacy_id_uses_js_code_units() {
    assert_eq!(host_id("QA.🦀"), "qa---");
}

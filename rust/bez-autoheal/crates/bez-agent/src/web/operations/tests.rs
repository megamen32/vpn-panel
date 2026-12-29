use super::*;
struct HistoryFixture(PathBuf);
impl HistoryFixture {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "bez-status-history-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        Self(path)
    }
    fn path(&self) -> PathBuf {
        self.0.join("history.json")
    }
    fn write(&self, bytes: &[u8]) {
        fs::write(self.path(), bytes).unwrap();
    }
}
impl Drop for HistoryFixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn projected_history(path: &Path) -> BTreeMap<String, DiagnosticsMeasurementView> {
    status_history_measurements(status_history_runs(path).unwrap(), "revision-a", "net-a").unwrap()
}
#[test]
fn status_history_preserves_revision_network_and_measurement_order() {
    let fixture = HistoryFixture::new();
    let runs = json!([
        {"configRevision":"old", "error":{}, "network":false, "results":"invalid stale run"},
        {"configRevision":"revision-a", "contextChanged":true, "results":false},
        {"configRevision":"revision-a", "networkChanged":true, "results":false},
        null,
        {"configRevision":"revision-a", "network":{"key":"net-b"}, "results":[
            {"endpoint":"route-a", "reachable":true, "speedMbps":999,
             "checkedAt":"2026-12-08T11:00:00Z"}]},
        {"configRevision":"revision-a", "network":{"key":"net-a"}, "results":[
            {"endpoint":"route-a", "reachable":false, "error":"current failure",
             "latencyMs":40, "checkedAt":"2026-12-08T10:00:00Z"}]},
        {"configRevision":"revision-a", "network":{"key":"net-a"}, "results":[
            {"endpoint":"route-a", "reachable":true, "speedMbps":12,
             "checkedAt":"2026-12-08T09:00:00Z",
             "speedCheckedAt":"2026-12-08T10:01:00Z"}]},
        {"configRevision":"revision-a", "network":{"key":"net-a"}, "results":[
            {"endpoint":"route-a", "reachable":true, "speedMbps":24,
             "checkedAt":"2026-12-08T08:00:00Z",
             "speedCheckedAt":"2026-12-08T10:02:00Z"}]},
        {"network":{"key":"net-a"}, "results":[{"endpoint":"unversioned","reachable":true}]}
    ]);
    fixture.write(
        &serde_json::to_vec(&json!({"runs":runs,"daily":{"unrelated":{"results":"archive"}}}))
            .unwrap(),
    );
    let actual = projected_history(&fixture.path());
    assert_eq!(actual.len(), 1);
    let measurement = &actual["route-a"];
    assert_eq!(measurement.reachable, Some(false));
    assert_eq!(measurement.error.as_deref(), Some("current failure"));
    assert_eq!(
        measurement.checked_at.as_deref(),
        Some("2026-12-08T10:00:00Z")
    );
    assert_eq!(measurement.latency_ms, Some(40));
    assert_eq!(measurement.speed_mbps, Some(24.0));
    assert_eq!(
        measurement.speed_checked_at.as_deref(),
        Some("2026-12-08T10:02:00Z")
    );
    fixture.write(&serde_json::to_vec(&runs).unwrap());
    assert_eq!(projected_history(&fixture.path()), actual);
    assert!(status_history_measurements(
        status_history_runs(&fixture.path()).unwrap(),
        "revision-a",
        "unknown"
    )
    .unwrap()
    .is_empty());
    fixture.write(br#"{"runs":[{"configRevision":"revision-a","results":"invalid current run"}]}"#);
    assert!(status_history_measurements(
        status_history_runs(&fixture.path()).unwrap(),
        "revision-a",
        "net-a"
    )
    .is_err());
}
#[test]
fn status_history_rejects_bad_json_and_unsafe_files() {
    let fixture = HistoryFixture::new();
    for bytes in [
        b"{}".as_slice(),
        b"null",
        b"{\"runs\":null}",
        b"{\"runs\":[]} false",
        b"{\"runs\":[],\"daily\":{\"broken\":[}}",
    ] {
        fixture.write(bytes);
        assert!(status_history_runs(&fixture.path()).is_err());
    }
    fixture.write(&vec![b' '; FILE_LIMIT as usize + 1]);
    assert!(status_history_runs(&fixture.path()).is_err());
    #[cfg(unix)]
    {
        let link = fixture.0.join("link.json");
        std::os::unix::fs::symlink(fixture.path(), &link).unwrap();
        assert!(status_history_runs(&link).is_err());
    }
    assert!(status_history_runs(&fixture.0).is_err());
}
#[test]
fn status_history_ignores_large_unused_archive() {
    let fixture = HistoryFixture::new();
    let run = json!({"configRevision":"revision-a","network":{"key":"net-a"},
            "results":[{"endpoint":"route-a","reachable":true,"latencyMs":12,
            "checkedAt":"2026-12-08T10:00:00Z","speedMbps":30}]});
    let row = r#"{"samples":100,"succeeded":98,"latencyMs":[1040,100],"speedMbps":[2000,20],"unrelated":["archive",true,null]}"#;
    let archive = std::iter::repeat_n(row, 65_000)
        .collect::<Vec<_>>()
        .join(",");
    let bytes = format!("{{\"daily\":{{\"old\":[{archive}]}},\"runs\":[{run}]}}").into_bytes();
    assert!(bytes.len() > 7_000_000 && bytes.len() < FILE_LIMIT as usize);
    fixture.write(&bytes);
    let legacy = || {
        let mut value = read_json(&fixture.path()).unwrap();
        let runs = value["runs"].as_array_mut().unwrap();
        status_history_measurements(std::mem::take(runs), "revision-a", "net-a").unwrap()
    };
    let expected = legacy();
    assert_eq!(projected_history(&fixture.path()), expected);
    if std::env::var_os("BEZ_STATUS_HISTORY_BENCH").is_some() {
        let repetitions = 8;
        let start = std::time::Instant::now();
        for _ in 0..repetitions {
            assert_eq!(legacy(), expected);
        }
        let legacy_time = start.elapsed();
        let start = std::time::Instant::now();
        for _ in 0..repetitions {
            assert_eq!(projected_history(&fixture.path()), expected);
        }
        let projected_time = start.elapsed();
        println!(
            "{}",
            json!({"benchmark":"actual-status-history-loader","bytes":bytes.len(),
                "repetitions":repetitions,"legacyMs":legacy_time.as_secs_f64()*1000.0,
                "projectedMs":projected_time.as_secs_f64()*1000.0,
                "ratio":projected_time.as_secs_f64()/legacy_time.as_secs_f64()})
        );
        assert!(
            projected_time < legacy_time / 2,
            "status polling still materializes the unused archive"
        );
    }
}
#[test]
fn utc_dates_match_history_wire_format() {
    assert_eq!(format_utc(0), "1970-01-01T00:00:00Z");
    assert_eq!(format_utc(951782400), "2000-02-29T00:00:00Z");
}
#[test]
fn precise_speed_requires_complete_fresh_measurement_and_keeps_failures_explicit() {
    let mut row = json!({"endpoint":"node-a","reachable":true,"latencyMs":12});
    let network = json!({"key":"network-a","path":"en0"});
    let fresh = json!({"endpoint":"node-a","status":"measured","speedProbeStatus":"measured","speedMbps":40.0,
            "speedProbeBytes":4*1024*1024,"downloadedBytes":4*1024*1024,"checkedAtUnixMs":1000,
            "network":network,"configRevision":"revision-a"});
    merge_precise_speed(&mut row, &fresh, "revision-a", &network);
    assert_eq!(row["speedMbps"], 40.0);
    assert_eq!(row["speedProbeBytes"], 4 * 1024 * 1024);
    assert_eq!(row["latencyMs"], 12);
    let mut stale = fresh.clone();
    stale["configRevision"] = json!("revision-b");
    merge_precise_speed(&mut row, &stale, "revision-a", &network);
    assert!(row["speedMbps"].is_null());
    assert_eq!(row["speedProbeStatus"], "superseded");
    assert_eq!(row["contextChanged"], true);
    let mut limited = json!({"endpoint":"node-a","status":"budget-limited","network":network,
            "configRevision":"revision-a","speedMbps":null});
    row = json!({"endpoint":"node-a","reachable":false});
    merge_precise_speed(&mut row, &limited, "revision-a", &network);
    assert_eq!(row["speedProbeStatus"], "budget-limited");
    assert!(row["speedMbps"].is_null());
    limited["status"] = json!("measured");
    limited["speedMbps"] = json!(30);
    limited["speedProbeBytes"] = json!(1024);
    merge_precise_speed(&mut row, &limited, "revision-a", &network);
    assert_eq!(row["speedProbeStatus"], "failed");
    assert!(row["speedMbps"].is_null());
}
#[test]
fn history_recovers_actual_eight_mib_overflow_without_losing_daily_data() {
    let fixture = HistoryFixture::new();
    let path = fixture.0.join("endpoint-diagnostics-history.json");
    let value = json!({"runs":[{"id":"previous","finishedAt":"2026-12-08T10:00:00Z"}],
            "daily":{"2026-11-30":{"runs":112,"failedRuns":2,"networks":{},
                "preserved": "x".repeat(FILE_LIMIT as usize)}}});
    write_json(&path, &value).unwrap();
    assert!(fs::metadata(&path).unwrap().len() > FILE_LIMIT);
    append_history_at(
        &fixture.0,
        json!({"id":"next","finishedAt":"2026-12-09T10:00:00Z"}),
    )
    .unwrap();
    assert!(fs::metadata(&path).unwrap().len() <= 4 * 1024 * 1024);
}

#[test]
fn history_rollup_preserves_networks_and_rejects_context_changed_metrics() {
    let mut days = json!({});
    for id in 0..2 {
        let changed = id == 0;
        rollup_history_run(&mut days, &json!({"id":format!("r-{id}"),"finishedAt":"2026-12-08T10:00:00Z",
                "network":{"key":if id%2==0{"net-a"}else{"net-b"},"label":"saved"},
                "contextChanged":changed,"results":[{"group":"main","endpoint":"route","reachable":true,"latencyMs":10.0}]})).unwrap();
    }
    let day = &days["2026-12-08"];
    assert_eq!(day["runs"], 2);
    assert_eq!(day["failedRuns"], 1);
    assert!(day["networks"]["net-a"]["routes"]
        .as_object()
        .unwrap()
        .is_empty());
    assert_eq!(
        day["networks"]["net-b"]["routes"]["main"]["route"]["latencyMs"],
        json!([10.0, 1])
    );
}

#[test]
fn warm_manual_pin_measures_without_switching() {
    let rows = json!([{"endpoint":"b","reachable":true},{"endpoint":"a","reachable":true},{"endpoint":"c","reachable":false},{"endpoint":"reserve-x","reachable":true},{"endpoint":"d","reachable":true}]);
    let plan =
        |source, selected, turn| speed_plan(rows.as_array().unwrap(), source, selected, turn);
    assert_eq!(plan("background", "b", 0), ["a", "b"]);
    assert_eq!(plan("background", "b", 1), ["d", "a"]);
    assert!(plan("background", "auto-balanced", 0).is_empty());
    assert_eq!(plan("manual", "b", 0), ["a", "b", "d"]);
}

#[test]
fn only_an_explicit_timeout_names_the_manual_probe_site() {
    use bez_probes::ProbeError;
    assert_eq!(
        manual_failures(&ProbeError::Timeout),
        json!([{"host":"www.google.com","reason":"timeout"}])
    );
    assert_eq!(manual_failures(&ProbeError::Unavailable), json!([]));
}

#[test]
fn every_saved_run_teaches_the_network_memory_and_a_broken_file_starts_anew() {
    let fixture = HistoryFixture::new();
    let file = fixture.0.join("network-memory.json");
    fs::write(&file, "{broken").unwrap();
    let known = || crate::network_memory::read(&fixture.0);
    assert!(known().networks.is_empty());
    for (id, key, kind) in [("a", "home", "wifi"), ("b", "phone", "usb")] {
        append_history_at(
            &fixture.0,
            json!({"id":id,"finishedAt":"2026-12-09T10:00:00Z","finishedAtUnixMs":1_796_810_400_000_u64,
                "network":{"key":key,"kind":kind},"networkChanged":false,"contextChanged":false,"error":null,
                "results":[{"endpoint":"de-tcp","reachable":true,"latencyMs":80,"speedMbps":20.0}]}),
        )
        .unwrap();
    }
    assert_eq!(
        known().networks.keys().collect::<Vec<_>>(),
        ["home", "phone"]
    );
    assert_eq!(
        known().networks["phone"].routes["de-tcp"].speed_mbps,
        Some(20.0)
    );
}

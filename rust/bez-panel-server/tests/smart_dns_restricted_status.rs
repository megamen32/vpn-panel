use bez_panel_server::{
    presentation::{
        smart_dns_page_sections, SmartDnsDraft, SmartDnsNotices, SmartDnsPageSectionsInput,
    },
    smart_dns_restricted_status::{
        read_restricted_services_status, restricted_status_page_view, RestrictedStatusReadError,
        RestrictedStatusSyntax, STATUS_READ_WARNING,
    },
};
use serde_json::{json, Value};
use std::{
    fs,
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

const AT: &str = "2026-01-03T22:04:05.001Z";
const EPOCH: i64 = 1_767_477_845_001;
struct FixtureSyntax;
impl RestrictedStatusSyntax for FixtureSyntax {
    fn timestamp_ms(&self, value: &str) -> Option<i64> {
        (value == AT).then_some(EPOCH)
    }
    fn is_https_url(&self, value: &str) -> bool {
        value == "https://status-source.test/feed"
    }
}
struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "bez-restricted-status-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn saved() -> Value {
    json!({"schemaVersion":2, "generatedAt":AT, "durationMs":15, "catalogUpdatedAt":AT, "observationalOnly":true,
        "run":{"probes":true,"externalFeeds":true,"attempts":1,"laneConcurrency":1},
        "sourceSummary":{"configured":3,"fetched":1,"failed":1,"skipped":0,"rules":2},
        "feeds":[
            {"id":"good","url":"https://status-source.test/feed","state":"ok","fetchedAt":AT,"durationMs":15,"ruleCount":2,"error":null},
            {"id":"bad","url":"https://status-source.test/feed","state":"error","fetchedAt":null,"durationMs":0,"ruleCount":0,"error":"feed unavailable"}
        ],
        "laneDefinitions":[{"id":"direct_ru","label":"Fixture lane","kind":"direct"}],
        "rows":[{"id":"one","label":"Fixture","route":"monitor","restriction":"fixture","externalFeeds":["good"],
            "lanes":{"direct_ru":{"reachable":false,"stability":"stable","attempts":1.0,"successes":1,
                "httpCode":200,"latencyMs":1.5,"remoteIp":null,"error":null,"evidence":[{
                    "attempt":1,"startedAt":AT,"durationMs":1,"curlExitCode":0,"reachable":true,
                    "httpCode":200,"latencyMs":1.5,"remoteIp":null,"error":null,"dnsAnswers":["192.0.2.1"]
                }]}}
        }],
        "summary":{"direct_ru":{"reachable":0,"stable":1,"flaky":0,"down":0,"skipped":0,"total":1,"attempts":1,"successes":1}},
        "writerExtension":{"opaque":"keep"}})
}
fn catalog() -> Value {
    json!({"updatedAt":AT,"lanEdgeIp":"192.0.2.90","publicEdges":[],"lanProxies":[],
        "sources":[{"repository":"fixture/source","refreshHours":3,
            "feeds":[{"id":"good"},{"id":"bad"},{"id":"not-recorded"}]}],
        "services":[{"id":"one","label":"Fixture","route":"monitor","restriction":"fixture","domains":["fixture.test"]}]})
}

async fn rendered(path: &std::path::Path, now_ms: i64) -> String {
    let result = read_restricted_services_status(path, &FixtureSyntax).await;
    let prepared = restricted_status_page_view(catalog(), result, now_ms);
    smart_dns_page_sections(SmartDnsPageSectionsInput {
        draft: SmartDnsDraft::Absent,
        delivery: None,
        check: None,
        revision: None,
        restricted: prepared.as_restricted(),
        smart_edge: None,
        rules_editor: None,
        geo_catalog: None,
        notices: SmartDnsNotices::default(),
    })
    .unwrap()
    .restricted_services
}

#[tokio::test]
async fn read_boundary_preserves_partial_evidence_and_existing_staleness_labels() {
    let scratch = Scratch::new();
    let path = scratch.0.join("status.json");
    assert!(read_restricted_services_status(&path, &FixtureSyntax)
        .await
        .unwrap()
        .is_none());
    let missing = rendered(&path, EPOCH).await;
    assert!(missing.contains("The first probe has not run yet."));
    assert!(!missing.contains("status file error"));

    fs::write(&path, saved().to_string()).unwrap();
    let valid = read_restricted_services_status(&path, &FixtureSyntax)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(valid.generated_at_ms(), EPOCH);
    assert_eq!(valid.value()["writerExtension"]["opaque"], "keep");
    assert_eq!(
        valid.value()["rows"][0]["lanes"]["direct_ru"]["evidence"][0]["dnsAnswers"][0],
        "192.0.2.1"
    );
    assert_eq!(
        valid.value()["rows"][0]["lanes"]["direct_ru"]["attempts"].as_u64(),
        Some(1)
    );
    let recent = rendered(&path, EPOCH + 90 * 60 * 1000).await;
    for marker in [
        "up to date",
        "good: 2 rules",
        "bad: source unavailable",
        "not-recorded: no data",
        "Unknown or contradictory state: stable",
        "no measurement",
    ] {
        assert!(recent.contains(marker), "missing {marker}");
    }
    assert!(rendered(&path, EPOCH + 90 * 60 * 1000 + 1)
        .await
        .contains(">stale</span>"));
}

#[tokio::test]
async fn malformed_or_unsafe_saved_file_is_a_warning_not_no_measurement_or_a_partial_success() {
    let scratch = Scratch::new();
    let path = scratch.0.join("status.json");
    for entry in [
        ("feeds[1].url", json!("http://status-source.test/feed")),
        ("rows[0].lanes.direct_ru.attempts", json!(2)),
        ("laneDefinitions[0].kind", json!("unknown")),
        ("generatedAt", json!("invalid")),
        ("summary.direct_ru.successes", json!(-1)),
        ("rows[0].lanes.direct_ru.error", json!({"overshared":true})),
    ] {
        let key = entry.0.replace("[", ".").replace("]", "");
        let pointer = format!("/{}", key.replace('.', "/"));
        let mut data = saved();
        *data.pointer_mut(&pointer).unwrap() = entry.1;
        fs::write(&path, data.to_string()).unwrap();
        assert!(
            matches!(
                read_restricted_services_status(&path, &FixtureSyntax).await,
                Err(RestrictedStatusReadError::InvalidStatus(_))
            ),
            "accepted {}",
            entry.0
        );
    }
    fs::write(&path, b"{malformed").unwrap();
    assert!(matches!(
        read_restricted_services_status(&path, &FixtureSyntax).await,
        Err(RestrictedStatusReadError::MalformedJson)
    ));
    let damaged = rendered(&path, EPOCH).await;
    assert!(damaged.contains(STATUS_READ_WARNING) && damaged.contains("status file error"));
    assert!(
        !damaged.contains("The first probe has not run yet.") && !damaged.contains("good: 2 rules")
    );
    assert!(matches!(
        read_restricted_services_status(&scratch.0, &FixtureSyntax).await,
        Err(RestrictedStatusReadError::Unreadable)
    ));
}

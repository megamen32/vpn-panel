use std::{
    fs,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use bez_panel_server::{
    presentation::smart_dns_delivery_section_html,
    smart_dns_delivery_status::{
        read_delivery_status, sibling_delivery_status_path, DeliveryStatusError,
    },
};
use serde_json::{json, Value};

const NOW: &str = "2026-01-03T22:04:05.001Z";
const REV: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const OLD: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("bez-delivery-{}-{nonce}", std::process::id()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn fallback(state: &str) -> Value {
    json!({"desiredRevision":REV,"state":state,"requestedAt":NOW,"updatedAt":NOW})
}

fn failure() -> Value {
    let mut expected = fallback("failed");
    expected["error"] = json!("Could not verify the saved delivery receipt");
    expected
}

#[tokio::test]
async fn canonical_saved_state_reaches_the_native_delivery_section() {
    let dir = Fixture::new();
    let status_file = sibling_delivery_status_path(&dir.0.join("smart-dns.json")).unwrap();
    assert_eq!(status_file, dir.0.join("smart-dns.json.delivery.json"));
    assert_eq!(
        read_delivery_status(&status_file, REV, true, NOW)
            .await
            .unwrap(),
        fallback("pending")
    );
    let saved = json!({"desiredRevision":REV,"state":"applied","updatedAt":"2026-01-02T00:00:00Z",
        "requestedAt":"2026-01-01T00:00:00Z","appliedAt":"2026-01-02T00:00:00Z",
        "targets":{"haos":{"appliedPolicyRevision":REV},"standby":{"appliedPolicyRevision":REV}}});
    fs::write(&status_file, saved.to_string()).unwrap();
    let actual = read_delivery_status(&status_file, REV, true, NOW)
        .await
        .unwrap();
    assert_eq!(actual, saved);
    assert!(smart_dns_delivery_section_html(Some(&actual))
        .unwrap()
        .contains("HAOS: confirmed · Standby: confirmed"));
    let mut wrong_ack = saved;
    wrong_ack["targets"]["standby"]["appliedPolicyRevision"] = json!(OLD);
    fs::write(&status_file, wrong_ack.to_string()).unwrap();
    let actual = read_delivery_status(&status_file, REV, true, NOW)
        .await
        .unwrap();
    assert_eq!(actual, failure());
    assert!(smart_dns_delivery_section_html(Some(&actual))
        .unwrap()
        .contains("HAOS: unconfirmed · Standby: unconfirmed"));
}

#[tokio::test]
async fn stale_missing_disabled_and_unverifiable_stay_distinct() {
    let dir = Fixture::new();
    let status_file = dir.0.join("configured-status.json");
    for (saved, expected) in [
        (r#"{"state":"nonsense"}"#.to_owned(), fallback("pending")),
        (
            json!({"state":"nonsense","desiredRevision":OLD}).to_string(),
            fallback("pending"),
        ),
        (
            json!({"state":"nonsense","desiredRevision":REV}).to_string(),
            failure(),
        ),
        ("not json".to_owned(), failure()),
        ("null".to_owned(), failure()),
    ] {
        fs::write(&status_file, saved).unwrap();
        assert_eq!(
            read_delivery_status(&status_file, REV, true, NOW)
                .await
                .unwrap(),
            expected
        );
    }
    let matching_failure = json!({"desiredRevision":REV,"state":"failed","error":"synthetic persisted failure",
        "updatedAt":"2026-01-01T00:00:00Z","requestedAt":"2026-01-01T00:00:00Z"});
    fs::write(&status_file, matching_failure.to_string()).unwrap();
    assert_eq!(
        read_delivery_status(&status_file, REV, true, NOW)
            .await
            .unwrap(),
        matching_failure
    );
    assert_eq!(
        read_delivery_status(&status_file, REV, false, NOW)
            .await
            .unwrap(),
        fallback("disabled")
    );
    assert_eq!(
        read_delivery_status(&dir.0, REV, true, NOW).await.unwrap(),
        failure()
    );
    assert!(matches!(
        read_delivery_status(Path::new("not-absolute"), REV, true, NOW).await,
        Err(DeliveryStatusError::InvalidPath)
    ));
}

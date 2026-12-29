use crate::restricted_probe::*;
#[test]
fn evidence_contract() {
    let denied = classify(Some(0), "403\t0.0125\t127.0.0.1", "");
    assert_eq!(denied["reachable"], true);
    assert_eq!(denied["latencyMs"], 13);
    let timeout = classify(Some(28), "000\t8.00", "timeout");
    let mixed = aggregate(&[denied, timeout.clone()]);
    assert_eq!(mixed["stability"], "flaky");
    assert_eq!(mixed["httpCode"], 403);
    assert_eq!(mixed["error"], "1/2 attempts failed: timeout");
    assert_eq!(aggregate(&[timeout.clone(), timeout])["stability"], "down");
}

#[test]
fn consumer_counts_dns_and_rejects_http_denial() {
    let result = consumer(
        classify(Some(0), "403\t0.01\t127.0.0.1", ""),
        "127.0.0.2",
        &["127.0.0.1".into()],
        5,
        15,
    );
    assert_eq!(result["reachable"], false);
    assert_eq!(result["error"], "Unexpected HTTP 403");
    assert_eq!(result["latencyMs"], 15);
    assert_eq!(result["dnsDurationMs"], 5);
}

#[test]
fn feed_matching_is_bidirectional_and_label_bounded() {
    let set = rules("# ignore\n domain:EXAMPLE.org.\nfull:example.org\nregexp:abc\nbad value");
    assert_eq!(set.len(), 1);
    assert!(related("example.org", "a.example.org"));
    assert!(related("a.example.org", "example.org"));
    assert!(!related("badexample.org", "example.org"));
}

#[test]
fn redact_before_reporting() {
    assert_eq!(
        sanitize(" https://name:pass@test/\napi_key=abc "),
        "https://[redacted]@test/ api_key=[redacted]"
    );
}

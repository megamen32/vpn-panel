use super::releases::clean;
use super::*;
#[test]
fn version_parity() {
    assert_eq!(
        clean("Xray 26.3.27 (Xray, Penetrates Everything.)"),
        "26.3.27"
    );
    assert_eq!(clean("sing-box version v1.13.4-rc.2"), "1.13.4-rc.2");
    assert_eq!(clean("unknown build"), "unknown");
    assert_eq!(target(" v1.2.3+test "), Some("1.2.3+test"));
    assert_eq!(target("v1.2.3;exit"), None);
}

#[test]
fn activation_requires_the_expected_engine_and_exact_version() {
    assert_eq!(
        verified_version("Xray 2.0.0 (build)\nnext", "xray", "2.0.0"),
        Ok("2.0.0")
    );
    assert_eq!(
        verified_version("sing-box version v2.0.0-rc.1", "sing-box", "2.0.0-rc.1"),
        Ok("2.0.0-rc.1")
    );
    for banner in [
        "",
        "2.0.0",
        "Xray 2.0.0-rc.1",
        "sing-box version 2.0.0",
        "error Xray 2.0.0",
    ] {
        assert!(verified_version(banner, "xray", "2.0.0").is_err());
    }
}

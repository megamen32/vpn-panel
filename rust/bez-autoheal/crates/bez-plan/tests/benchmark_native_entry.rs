use std::{fs, path::PathBuf, process::Command};

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let path =
            std::env::temp_dir().join(format!("bez-benchmark-native-{}", std::process::id()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn separates_per_node_dns_requests_from_projection_and_keeps_fixture_compatibility() {
    let dir = Fixture::new();
    let fixture = dir.0.join("fixture.json");
    let template = dir.0.join("template.json");
    let result = dir.0.join("result.json");
    let input = r#"{"nodes":[
      {"id":"de-direct","enabled":true,"kind":"vless-reality","address":"de.test","port":443},
      {"id":"smart-us-relay","enabled":true,"kind":"vless-reality","address":"us.test","port":443},
      {"id":"full-de-node","enabled":true,"kind":"vless-reality","address":"de.test","port":443},
      {"id":"full-us-disabled","enabled":false}],
      "hosts":{"germany":"germany","us":"us","usRelayOverride":"usRelayOverride"},
      "rotateProxy5Us":true,"resolvedIpv4ByNode":{"0":"192.0.2.1","2":"192.0.2.2"}}"#;
    fs::write(&fixture, input).unwrap();
    fs::write(&template, "{}").unwrap();
    let lookup = Command::new(env!("CARGO_BIN_EXE_bez-plan"))
        .args(["benchmark-test-plan", "--lookups", "--fixture"])
        .arg(&fixture)
        .output()
        .unwrap();
    assert!(
        lookup.status.success(),
        "{}",
        String::from_utf8_lossy(&lookup.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&lookup.stdout).unwrap(),
        serde_json::json!([{"index":0,"host":"germany"},{"index":2,"host":"germany"}])
    );
    let render = Command::new(env!("CARGO_BIN_EXE_bez-plan"))
        .args(["benchmark-test-plan", "--fixture"])
        .arg(&fixture)
        .arg(&result)
        .arg(&template)
        .status()
        .unwrap();
    assert!(render.success());
    let saved: serde_json::Value = serde_json::from_slice(&fs::read(&result).unwrap()).unwrap();
    assert_eq!(
        saved["endpointExpectations"]["de-direct"]["exitIp"],
        "192.0.2.1"
    );
    assert_eq!(
        saved["endpointExpectations"]["full-de-node"]["exitIp"],
        "192.0.2.2"
    );
    assert!(saved["endpointExpectations"]["smart-us-relay"]
        .get("exitIp")
        .is_none());
}

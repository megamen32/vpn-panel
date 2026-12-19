use std::io::Write;
use std::process::{Command, Output, Stdio};

fn check(platform: &str, input: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_bez"))
        .args([
            "desktop-dns-bundle-check",
            "--json",
            "--platform",
            platform,
            "--socks-port",
            "28108",
        ])
        .env_remove("BEZ_DESKTOP_STATE_DIR")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn binary_emits_compile_only_nonsecret_metadata() {
    let json = format!(
        r#"{{"desktopSmartDns":{{"revision":"{}","rules":[{{"id":"fixture-id","text":"hidden.example","match":"suffix","through":["vpn2"],"conditions":["externalDns"]}}]}},"private":"secret-placeholder"}}"#,
        "0".repeat(64)
    );
    let out = check("macos", json.as_bytes());
    assert!(out.status.success());
    assert!(out.stderr.is_empty());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&out.stdout).unwrap(),
        serde_json::json!({"compile_only":true,"network_readiness_verified":false,
          "go_loopback":"127.0.0.1","go_port":21553,"synthetic_route":"203.0.113.1/32"})
    );
    let invalid = check(
        "windows",
        br#"{"desktopSmartDns":{"hidden.example":"secret-placeholder"}}"#,
    );
    assert!(!invalid.status.success());
    assert!(invalid.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&invalid.stderr);
    assert!(!stderr.contains("hidden.example"));
    assert!(!stderr.contains("secret-placeholder"));
}

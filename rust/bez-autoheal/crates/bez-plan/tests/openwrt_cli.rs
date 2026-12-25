use std::io::Write;
use std::process::{Command, Stdio};

fn render(payload: &str) -> std::process::Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_bez-plan"))
        .args(["openwrt-dns-rules", "--json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(payload.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn active_internal_routes_sort_deduplicate_and_preserve_newline_contract() {
    let output = render(
        r#"{"schemaVersion":1,"rules":[
      {"text":"z.example","match":"suffix","through":["vusa","vpn2"],"conditions":["internalDns","vpn"]},
      {"text":"direct.example","match":"suffix","through":["direct"],"conditions":["internalDns"]},
      {"text":"a.example","match":"exact","through":["vpn2"],"conditions":["internalDns"]},
      {"text":"a.example","match":"suffix","through":["vusa"],"conditions":["internalDns"]},
      {"text":"geosite:test","match":"set","through":["vusa"],"conditions":["vpn"]},
      {"text":"outer.example","match":"suffix","through":["vusa"],"conditions":["externalDns"]}]}"#,
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"a.example\nz.example\n");
    assert_eq!(render(r#"{"schemaVersion":1,"rules":[]}"#).stdout, b"\n");
}

#[test]
fn malformed_protocol_fails_closed_without_a_partial_render() {
    for payload in [
        r#"{"schemaVersion":2,"rules":[]}"#,
        r#"{"schemaVersion":1,"rules":[{"text":"x","match":"exact","through":[],"conditions":["internalDns"]}]}"#,
        r#"{"schemaVersion":1,"rules":[{"text":"x\nother","match":"exact","through":["vpn2"],"conditions":["internalDns"]}]}"#,
    ] {
        let output = render(payload);
        assert!(!output.status.success(), "accepted {payload}");
        assert!(output.stdout.is_empty());
    }
}

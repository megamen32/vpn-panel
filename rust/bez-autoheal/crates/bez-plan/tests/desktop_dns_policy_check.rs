fn diagnostic(input: &str) -> Result<Option<String>, Box<dyn std::error::Error>> {
    bez_plan::execute(
        &["desktop-dns-policy-check".into(), "--json".into()],
        input.as_bytes(),
    )
}

#[test]
fn diagnostic_discloses_only_availability() {
    let valid = format!(
        r#"{{"desktopSmartDns":{{"revision":"{}","rules":[{{"id":"private-id","text":"private.example","match":"exact","through":["direct"],"conditions":["externalDns"]}}]}},"accessToken":"sentinel-secret"}}"#,
        "0".repeat(64)
    );
    assert_eq!(
        diagnostic(&valid).unwrap().as_deref(),
        Some("{\"available\":true}\n")
    );
    assert_eq!(
        diagnostic(r#"{"rules":[]}"#).unwrap().as_deref(),
        Some("{\"available\":false}\n")
    );
}

#[test]
fn diagnostic_errors_do_not_echo_malformed_values() {
    let err = diagnostic(r#"{"desktopSmartDns":{"very-private.example":"sentinel-secret"}}"#)
        .unwrap_err();
    assert!(!err.to_string().contains("very-private"));
    assert!(!err.to_string().contains("sentinel-secret"));
}

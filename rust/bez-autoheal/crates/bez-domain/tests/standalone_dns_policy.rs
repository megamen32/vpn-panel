use bez_domain::standalone_dns_policy::project_go_policy;
use serde_json::{json, Value};

const REVISION: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn policy() -> Value {
    json!({
        "revision": REVISION,
        "rules":[
            {"id":"preferred-first","text":"example.test","match":"suffix","through":["vusa","vpn2"],"conditions":["externalDns","internalDns","vpn"]},
            {"id":"same-specificity-second","text":"example.test","match":"suffix","through":["vpn2","vusa"],"conditions":["internalDns"]},
            {"id":"exception","text":"direct.example.test","match":"exact","through":["direct"],"conditions":["internalDns","vpn"]},
            {"id":"vpn-only","text":"geosite:example-category","match":"set","through":["vpn2"],"conditions":["vpn"]},
            {"id":"public-only","text":"public.example.test","match":"exact","through":["direct"],"conditions":["externalDns"]}
        ]
    })
}

fn project(input: &Value) -> Result<Value, String> {
    project_go_policy(&serde_json::to_vec(input).unwrap())
        .map(|output| serde_json::to_value(output).unwrap())
        .map_err(|error| error.to_string())
}

#[test]
fn emits_only_go_fields_and_keeps_canonical_rows_and_array_order() {
    let source = policy();
    let output = project(&source).unwrap();
    assert_eq!(
        output,
        json!({"policyRevision":REVISION,"rules":source["rules"]})
    );
}

#[test]
fn rejects_desktop_tuples_go_config_and_outer_server_sync_envelopes() {
    let fixtures = [
        json!({"revision":REVISION, "rules":[["proxy",["example.test"],[]]]}),
        json!({"revision":REVISION, "rules":policy()["rules"], "sync":{"url":"https://example.test"}}),
        json!({"policy":policy(), "clients":[]}),
        json!({"revision":REVISION,"rules":policy()["rules"],"defaultRoute":"proxy"}),
    ];
    for fixture in fixtures {
        assert!(project(&fixture).unwrap_err().contains("snapshot"));
    }
}

#[test]
fn rejects_invalid_canonical_rows_as_a_unit_instead_of_widening_or_dropping() {
    let mut fixtures = vec![];
    for (field, invalid) in [
        ("through", json!(["vpN2"])),
        ("through", json!(["direct", "vpn2"])),
        ("through", json!(["vpn2", "vpn2"])),
        ("through", json!([])),
        ("conditions", json!(["localDns"])),
        ("conditions", json!(["internalDns", "internalDns"])),
        ("conditions", json!(null)),
        ("conditions", json!([])),
        ("match", json!("regex")),
        ("match", json!("set")),
        ("text", json!("*.example.test")),
        ("text", json!("example..test")),
        ("text", json!(" EXAMPLE.test.")),
        ("text", json!(".example.test")),
    ] {
        let mut fixture = policy();
        fixture["rules"][0][field] = invalid;
        fixtures.push(fixture);
    }
    let mut unknown_row_field = policy();
    unknown_row_field["rules"][0]["futureQualifier"] = json!(true);
    fixtures.push(unknown_row_field);
    let mut duplicate_id = policy();
    duplicate_id["rules"][1]["id"] = duplicate_id["rules"][0]["id"].clone();
    fixtures.push(duplicate_id);
    let mut set_with_dns_scope = policy();
    set_with_dns_scope["rules"][3]["conditions"] = json!(["internalDns", "vpn"]);
    fixtures.push(set_with_dns_scope);
    for fixture in fixtures {
        assert!(project(&fixture).is_err());
    }
}

#[test]
fn rejects_missing_malformed_duplicate_revision_or_empty_rules() {
    let mut invalid_revision = policy();
    invalid_revision["revision"] = json!("1234");
    assert!(project(&invalid_revision).unwrap_err().contains("revision"));
    let empty = json!({"revision":REVISION,"rules":[]});
    assert!(project(&empty).unwrap_err().contains("rules"));
    let raw = format!(
        r#"{{"revision":"{}","revision":"{}","rules":{}}}"#,
        REVISION,
        REVISION,
        policy()["rules"]
    );
    assert!(project_go_policy(raw.as_bytes()).is_err());
}

#[test]
fn bounds_snapshot_before_deserialization() {
    let oversize = vec![b' '; (1024 * 1024) + 1];
    let error = project_go_policy(&oversize).unwrap_err();
    assert!(error.to_string().contains("size"));
}

#[test]
fn desktop_client_response_extracts_only_the_reviewed_nested_field() {
    use bez_domain::standalone_dns_policy::project_desktop_policy_response;
    let legacy_only =
        json!({"rules": policy()["rules"], "revision": REVISION, "recommendations": {}});
    let parse =
        |input: &Value| project_desktop_policy_response(&serde_json::to_vec(input).unwrap());
    assert!(parse(&legacy_only).unwrap().is_none());

    let envelope = json!({"rules":[{"unknown":"do-not-use"}],"desktopSmartDns":policy()});
    let output = parse(&envelope).unwrap().unwrap();
    assert_eq!(
        serde_json::to_value(output).unwrap(),
        json!({"policyRevision":REVISION,"rules":policy()["rules"]})
    );
}

#[test]
fn desktop_response_never_falls_back_on_present_but_invalid_field() {
    use bez_domain::standalone_dns_policy::project_desktop_policy_response;
    for raw in [
        br#"{"rules":[],"desktopSmartDns":null}"#.as_slice(),
        br#"{"desktopSmartDns":{"rules":[]}}"#.as_slice(),
        br#"{"desktopSmartDns":null,"desktopSmartDns":null}"#.as_slice(),
        br#"[]"#.as_slice(),
    ] {
        assert!(project_desktop_policy_response(raw).is_err());
    }
}

#[test]
fn nested_snapshot_and_rows_must_be_named_objects_not_positional_arrays() {
    let source = policy();
    let positional = json!([REVISION, source["rules"]]);
    let row = json!([
        "private-id",
        "private.example",
        "exact",
        ["direct"],
        ["externalDns"]
    ]);
    let pos_row = json!({"revision":REVISION,"rules":[row]});
    for input in [positional, pos_row] {
        assert!(project(&input).is_err());
    }
}

#[test]
fn desktop_response_has_a_separate_budget_for_reviewed_snapshot() {
    use bez_domain::standalone_dns_policy::project_desktop_policy_response;
    let oversize_nested = format!(
        "{{\"desktopSmartDns\":{{{}\"revision\":\"{}\",\"rules\":{}}}}}",
        " ".repeat(256 * 1024),
        REVISION,
        policy()["rules"]
    );
    let oversize_envelope = format!("{{\"unrelated\":\"{}\"}}", "x".repeat(1024 * 1024));
    assert_ne!(
        project_desktop_policy_response(oversize_nested.as_bytes()).unwrap_err(),
        project_desktop_policy_response(oversize_envelope.as_bytes()).unwrap_err(),
    );
}

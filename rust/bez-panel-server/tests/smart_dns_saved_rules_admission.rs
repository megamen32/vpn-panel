#![cfg(feature = "subscription-pg-sqlx")]

use bez_domain::smart_dns_policy_normalize::PolicyNormalizationInputs;
use bez_panel_server::smart_dns_saved_rules_admission::{
    admit_saved_rules, SavedRulesAdmissionError,
};
use serde_json::{json, Value};

const EXPECTED: &str = "aaaaaaaabbbbbbbbccccccccddddddddeeeeeeeeffffffff0123456789abcdef";
const OTHER: &str = "0aaaaaaaaaaaaaaabbbbbbbbbbbbbbbbccccccccccccccccddddddddddddddd";
const INPUTS: PolicyNormalizationInputs<'static> = PolicyNormalizationInputs {
    protected_proxy_suffixes: &["protected.test"],
    openai_lan_suffixes: &["ai.test"],
    openai_lan_domains: &["api.example.test"],
};

#[test]
fn existing_editor_admission_is_strict_without_exposing_request_details() {
    let bad = [
        (Value::Null, SavedRulesAdmissionError::InvalidForm, 400),
        (
            json!({"rules":[], "revision":EXPECTED}),
            SavedRulesAdmissionError::InvalidForm,
            400,
        ),
        (
            json!({"rules":"x", "revision":EXPECTED}),
            SavedRulesAdmissionError::InvalidForm,
            400,
        ),
        (
            json!({"rules":"[]", "revision":EXPECTED.to_uppercase()}),
            SavedRulesAdmissionError::InvalidForm,
            400,
        ),
        (
            json!({"rules":"[]", "revision":format!("{EXPECTED}\n")}),
            SavedRulesAdmissionError::InvalidForm,
            400,
        ),
        (
            json!({"rules":"{broken", "revision":EXPECTED}),
            SavedRulesAdmissionError::InvalidRulesJson,
            500,
        ),
        (
            json!({"rules":"{}", "revision":EXPECTED}),
            SavedRulesAdmissionError::RulesMustBeArray,
            500,
        ),
        (
            json!({"rules":"[{}]", "revision":EXPECTED}),
            SavedRulesAdmissionError::InvalidRules,
            500,
        ),
        (
            json!({"rules":"😀", "revision":EXPECTED}),
            SavedRulesAdmissionError::InvalidRulesJson,
            500,
        ),
    ];
    for (body, expected, code) in bad {
        let error = admit_saved_rules(&body).unwrap_err();
        assert_eq!(error, expected, "body: {body}");
        assert_eq!(error.legacy_status_code(), code);
    }
}

#[test]
fn revision_and_full_policy_normalization_remain_separate_from_mutation() {
    let raw = json!([
        {"id":" example ", "text":".TeSt.Example.", "match":"suffix", "through":["vpn2","vpn2"],"conditions":["vpn","internalDns","vpn"]},
        {"id":"override", "text":"protected.test", "match":"suffix", "through":["direct"],"conditions":["externalDns"]},
        {"id":"lan", "text":"api.example.test", "match":"exact", "through":["direct"],"conditions":["internalDns"]}
    ]);
    let body = json!({"rules":raw.to_string(),"revision":EXPECTED, "unrelated":"ignored"});
    let request = admit_saved_rules(&body).unwrap();
    assert_eq!(request.expected_revision(), EXPECTED);
    assert_eq!(
        serde_json::to_value(request.editor_rules()).unwrap()[0],
        json!({
            "id":"example","text":"test.example","match":"suffix","through":["vpn2"],"conditions":["internalDns","vpn"]
        })
    );
    assert_eq!(
        request
            .check_observed_revision(OTHER)
            .unwrap_err()
            .legacy_status_code(),
        409
    );
    let checked = request.check_observed_revision(EXPECTED).unwrap();
    let policy = checked.normalize_for_commit(INPUTS).unwrap();
    assert_eq!(
        serde_json::to_value(policy).unwrap(),
        json!([
            {"id":"openai-us:suffix:ai.test","text":"ai.test","match":"suffix","through":["vusa"],"conditions":["internalDns"]},
            {"id":"openai-us:exact:api.example.test","text":"api.example.test","match":"exact","through":["vusa"],"conditions":["internalDns"]},
            {"id":"protected:protected.test","text":"protected.test","match":"suffix","through":["vpn2"],"conditions":["externalDns","internalDns","vpn"]},
            {"id":"example","text":"test.example","match":"suffix","through":["vpn2"],"conditions":["internalDns","vpn"]},
            {"id":"lan","text":"api.example.test","match":"exact","through":["vusa"],"conditions":["internalDns"]}
        ])
    );
}

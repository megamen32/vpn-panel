use bez_domain::smart_dns_policy_normalize::{normalize_saved, PolicyNormalizationInputs};
use serde_json::json;

#[test]
fn saved_policy_preserves_panel_overlay_order_and_ignores_saved_revision() {
    let source = json!({"revision": "not-current", "updatedAt": "fixture",
      "rules": [
        {"id":"forbid","text":"sub.guard.example.test","match":"suffix","through":["direct"],"conditions":["internalDns"]},
        {"id":"openai-us:obsolete","text":"obsolete.example.test","match":"exact","through":["vpn2"],"conditions":["internalDns"]},
        {"id":"retain","text":" .Sub.AI.Example.Test. ","match":"suffix","through":["vpn2","vusa","vpn2"],"conditions":["vpn","internalDns","externalDns","vpn"]},
        {"id":"internal-only","text":"other.ai.example.test","match":"exact","through":["vpn2"],"conditions":["internalDns"]}
    ]});
    let inputs = PolicyNormalizationInputs {
        protected_proxy_suffixes: &["guard.example.test"],
        openai_lan_suffixes: &["ai.example.test"],
        openai_lan_domains: &["exact.example.test"],
    };
    let (rules, updated_at) = normalize_saved(source, inputs).unwrap();
    assert_eq!(updated_at.as_deref(), Some("fixture"));
    assert_eq!(
        serde_json::to_value(rules).unwrap(),
        json!([
            {"id":"openai-us:suffix:ai.example.test","text":"ai.example.test","match":"suffix","through":["vusa"],"conditions":["internalDns"]},
            {"id":"openai-us:exact:exact.example.test","text":"exact.example.test","match":"exact","through":["vusa"],"conditions":["internalDns"]},
            {"id":"protected:guard.example.test","text":"guard.example.test","match":"suffix","through":["vpn2"],"conditions":["externalDns","internalDns","vpn"]},
            {"id":"retain","text":"sub.ai.example.test","match":"suffix","through":["vpn2","vusa"],"conditions":["externalDns","vpn"]},
            {"id":"internal-only","text":"other.ai.example.test","match":"exact","through":["vusa"],"conditions":["internalDns"]}
        ])
    );
}

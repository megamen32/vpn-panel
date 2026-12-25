#![cfg(feature = "subscription-pg-sqlx")]

use std::{
    fs,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use bez_domain::routing_policy::RoutingRule;
use bez_panel_server::smart_dns_policy_reader::{
    read_smart_dns_policy, PolicyReadError, TrustedPolicyInputs,
};
use serde_json::{json, Value};

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("bez-policy-{}-{nonce}", std::process::id()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const AT: &str = "2026-01-03T22:04:05.001Z";
const REV: &str = "fixture-authoritative-revision";
fn rule(id: &str, text: &str, mode: &str, through: &[&str], conditions: &[&str]) -> Value {
    json!({"id":id,"text":text,"match":mode,"through":through,"conditions":conditions})
}
fn inputs(default_rules: &[RoutingRule]) -> TrustedPolicyInputs<'_> {
    TrustedPolicyInputs {
        default_rules,
        protected_proxy_suffixes: &["guard.example.test"],
        openai_lan_suffixes: &["ai.example.test"],
        openai_lan_domains: &["exact.example.test"],
    }
}

#[tokio::test]
async fn read_normalizes_legacy_precedence_and_joins_only_a_matching_trusted_revision() {
    let dir = Fixture::new();
    let file = dir.0.join("policy.json");
    let source = json!({"revision":"present-but-not-trusted","updatedAt":AT,"rules":[
        rule(" forbid ","sub.guard.example.test","suffix",&["direct"],&["internalDns"]),
        rule("protected:obsolete","obsolete.example.test","suffix",&["vpn2"],&["vpn"]),
        rule(" retain "," .Sub.AI.Example.Test. ","suffix",&["vpn2","vusa","vpn2"],&["vpn","internalDns","externalDns","vpn"]),
        rule("internal-only","other.ai.example.test","exact",&["vpn2"],&["internalDns"]),
        rule("Geo","GEOSITE:Category-RU","set",&["direct"],&["vpn"])
    ]});
    fs::write(&file, source.to_string()).unwrap();
    let result = read_smart_dns_policy(&file, inputs(&[])).await.unwrap();
    let expected: Vec<RoutingRule> = serde_json::from_value(json!([
        rule(
            "openai-us:suffix:ai.example.test",
            "ai.example.test",
            "suffix",
            &["vusa"],
            &["internalDns"]
        ),
        rule(
            "openai-us:exact:exact.example.test",
            "exact.example.test",
            "exact",
            &["vusa"],
            &["internalDns"]
        ),
        rule(
            "protected:guard.example.test",
            "guard.example.test",
            "suffix",
            &["vpn2"],
            &["externalDns", "internalDns", "vpn"]
        ),
        rule(
            "retain",
            "sub.ai.example.test",
            "suffix",
            &["vpn2", "vusa"],
            &["externalDns", "vpn"]
        ),
        rule(
            "internal-only",
            "other.ai.example.test",
            "exact",
            &["vusa"],
            &["internalDns"]
        ),
        rule("Geo", "geosite:category-ru", "set", &["direct"], &["vpn"])
    ]))
    .unwrap();
    assert_eq!(result.rules(), expected);
    assert_eq!(result.updated_at(), Some(AT));
    let canonical = result.prepare_canonical_revision().unwrap();
    assert_eq!(canonical.revision().len(), 64);
    assert_eq!(canonical.rules(), expected);
    assert_ne!(canonical.revision(), "present-but-not-trusted");

    assert!(matches!(
        result.bind_revision(REV, &[]),
        Err(PolicyReadError::RevisionMismatch)
    ));
    let prepared = result.bind_revision(REV, &expected).unwrap();
    assert_eq!(prepared.revision(), REV);
    assert_eq!(prepared.rules(), expected);
    assert_eq!(prepared.to_json()["revision"], REV);
    let editor = json!({"revision":prepared.revision(),"rules":prepared.rules(),
       "protectedSuffixes":["guard.example.test"],"controlCidrs":[]});
    use bez_panel_server::presentation::{
        smart_dns_page_html, SmartDnsDraft, SmartDnsNotices, SmartDnsPageInput,
        SmartDnsPageSectionsInput,
    };
    let sections = SmartDnsPageSectionsInput {
        draft: SmartDnsDraft::Absent,
        delivery: None,
        check: None,
        revision: Some(prepared.revision()),
        restricted: Default::default(),
        smart_edge: None,
        rules_editor: Some(&editor),
        geo_catalog: None,
        notices: SmartDnsNotices {
            route_error: None,
            edge_message: None,
            edge_error: None,
        },
    };
    let html =
        smart_dns_page_html(SmartDnsPageInput::from_prepared_sections(sections).unwrap()).unwrap();
    assert!(html.contains("sub.ai.example.test"));
    assert!(html.contains(REV));
    assert!(!html.contains("present-but-not-trusted"));
}

#[tokio::test]
async fn old_groups_missing_policy_and_invalid_saved_input_are_distinct() {
    let dir = Fixture::new();
    let file = dir.0.join("policy.json");
    let defaults: Vec<RoutingRule> = serde_json::from_value(json!([rule(
        "explicit-default",
        "fallback.example.test",
        "exact",
        &["direct"],
        &["vpn"]
    )]))
    .unwrap();
    let missing = read_smart_dns_policy(&file, inputs(&defaults))
        .await
        .unwrap();
    assert_eq!(missing.rules(), defaults);
    assert_eq!(missing.updated_at(), None);
    assert_eq!(
        missing.prepare_canonical_revision().unwrap().rules(),
        defaults
    );

    fs::write(
        &file,
        r#"{"directDomains":["DIRECT.example.test"],"vusaProxySuffixes":["relay.example.test"]}"#,
    )
    .unwrap();
    let migrated = read_smart_dns_policy(&file, inputs(&defaults))
        .await
        .unwrap();
    assert_eq!(migrated.rules().last().unwrap().text, "relay.example.test");
    assert_eq!(
        migrated
            .rules()
            .iter()
            .map(|row| row.text.as_str())
            .collect::<Vec<_>>(),
        [
            "ai.example.test",
            "exact.example.test",
            "guard.example.test",
            "direct.example.test",
            "relay.example.test"
        ]
    );
    fs::write(&file, "{unfinished").unwrap();
    assert!(matches!(
        read_smart_dns_policy(&file, inputs(&defaults)).await,
        Err(PolicyReadError::MalformedJson)
    ));
    fs::write(
        &file,
        r#"{"blockDomains":["not-silently-migrated.example.test"]}"#,
    )
    .unwrap();
    assert!(matches!(
        read_smart_dns_policy(&file, inputs(&defaults)).await,
        Err(PolicyReadError::InvalidRules)
    ));
    assert!(matches!(
        read_smart_dns_policy(&dir.0, inputs(&defaults)).await,
        Err(PolicyReadError::Unreadable)
    ));
    assert!(matches!(
        read_smart_dns_policy(Path::new("relative"), inputs(&defaults)).await,
        Err(PolicyReadError::InvalidPath)
    ));
}

#[tokio::test]
#[ignore = "uses a separate synthetic legacy Node normalization fixture supplied by the operator"]
async fn candidate_matches_legacy_policy_reader_fixture() {
    let source = PathBuf::from(
        std::env::var_os("BEZ_LEGACY_POLICY_FIXTURE").expect("absolute fixture path"),
    );
    assert!(source.is_absolute());
    let fixture: Value = serde_json::from_slice(&fs::read(source).unwrap()).unwrap();
    let strings = |key| {
        fixture[key]
            .as_array()
            .unwrap()
            .iter()
            .map(|value| value.as_str().unwrap())
            .collect::<Vec<_>>()
    };
    let protected = strings("protected");
    let suffixes = strings("suffixes");
    let domains = strings("domains");
    let root = Fixture::new();
    let defaults: Vec<RoutingRule> = serde_json::from_value(fixture["defaults"].clone()).unwrap();
    for (index, item) in fixture["cases"].as_array().unwrap().iter().enumerate() {
        let file = root.0.join(format!("policy-{index}.json"));
        let expected = &item["expected"];
        let expected_rules: Vec<RoutingRule> =
            serde_json::from_value(expected["rules"].clone()).unwrap();
        if let Some(saved) = item.get("saved") {
            fs::write(&file, saved.to_string()).unwrap();
        }
        let observed = read_smart_dns_policy(
            &file,
            TrustedPolicyInputs {
                default_rules: &defaults,
                protected_proxy_suffixes: &protected,
                openai_lan_suffixes: &suffixes,
                openai_lan_domains: &domains,
            },
        )
        .await
        .unwrap();
        assert_eq!(
            serde_json::to_string(observed.rules()).unwrap(),
            item["ruleJson"].as_str().unwrap()
        );
        let revision = expected["revision"].as_str().unwrap();
        let authority = observed.bind_revision(revision, &expected_rules).unwrap();
        assert_eq!(&authority.to_json(), expected);
        let canonical = observed.prepare_canonical_revision().unwrap();
        assert_eq!(canonical.revision(), revision);
        assert_eq!(&canonical.to_json(), expected);
    }
}

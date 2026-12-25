#![cfg(all(unix, feature = "subscription-pg-sqlx"))]

use axum::http::HeaderValue;
use bez_panel_server::{
    smart_dns_page_native_read::NativeSmartDnsPolicyInputs,
    subscription_pg_port::AccountDetails,
    subscription_sqlx::{happ_json_producer::routing::SavedHappRouting, ApprovedHappRouting},
};
use serde_json::Value;
use std::{
    fs,
    os::unix::fs::DirBuilderExt,
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

struct Lab(PathBuf);
impl Lab {
    fn new() -> Self {
        let n = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let lab = PathBuf::from(format!(
            "/var/tmp/happ-routing-test-{}-{n}",
            std::process::id()
        ));
        fs::DirBuilder::new().mode(0o700).create(&lab).unwrap();
        Self(lab)
    }
}
impl Drop for Lab {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[tokio::test]
async fn approved_saved_route_matches_node_bytes_and_missing_default_exactly() {
    let lab = Lab::new();
    let fixture: Value =
        serde_json::from_str(include_str!("fixtures/happ-routing-link/legacy.json")).unwrap();
    let owner = &fixture["nativeInputs"];
    let policy = || NativeSmartDnsPolicyInputs {
        default_rules: serde_json::from_value(owner["default_rules"].clone()).unwrap(),
        protected_proxy_suffixes: serde_json::from_value(owner["protected_proxy_suffixes"].clone())
            .unwrap(),
        openai_lan_suffixes: serde_json::from_value(owner["openai_lan_suffixes"].clone()).unwrap(),
        openai_lan_domains: serde_json::from_value(owner["openai_lan_domains"].clone()).unwrap(),
        control_direct_cidrs: Vec::new(),
    };
    let provider_code = HeaderValue::from_static("fixture-provider");
    let base = fixture["base"].as_str().unwrap();
    let account = AccountDetails {
        account_id: "fixture".into(),
        display_name: "unused".into(),
        login: "unused".into(),
        xray_uuid: "unused".into(),
    };
    for case in fixture["fixtures"].as_array().unwrap() {
        let path = lab
            .0
            .join(format!("{}.json", case["name"].as_str().unwrap()));
        if !case["saved"].is_null() {
            fs::write(&path, case["saved"].to_string()).unwrap();
        }
        let owner =
            SavedHappRouting::new(path, base.into(), provider_code.clone(), policy()).unwrap();
        assert_eq!(owner.provider_code(), provider_code);
        assert_eq!(
            owner.approved_routing_link(&account).await.unwrap(),
            case["link"].as_str().unwrap()
        );
    }
    let malformed = lab.0.join("malformed.json");
    fs::write(&malformed, b"{").unwrap();
    let owner =
        SavedHappRouting::new(malformed, base.into(), provider_code.clone(), policy()).unwrap();
    assert!(owner.approved_routing_link(&account).await.is_err());
    let mut unknown_default = policy();
    unknown_default.default_rules.clear();
    assert!(SavedHappRouting::new(
        lab.0.join("unknown-default"),
        base.into(),
        provider_code.clone(),
        unknown_default
    )
    .is_err());
    assert!(SavedHappRouting::new(
        PathBuf::from("relative.json"),
        base.into(),
        provider_code.clone(),
        policy()
    )
    .is_err());
    assert!(SavedHappRouting::new(lab.0.join("base"), "".into(), provider_code, policy()).is_err());
}

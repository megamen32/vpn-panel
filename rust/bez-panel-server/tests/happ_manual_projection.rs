#![cfg(feature = "subscription-pg-sqlx")]

use bez_panel_server::{
    subscription_happ_json::{happ_json_document, PreparedAuto},
    subscription_sqlx::happ_json_producer::manual::{
        manual_profiles_without_auto, ApprovedManualHappSettings, ManualHappNotReady,
    },
    subscription_sqlx_http::ranking::AssignedEndpoint,
};
use serde_json::{json, Value};

fn field<'a>(row: &'a Value, name: &str) -> &'a str {
    row[name].as_str().unwrap()
}

#[test]
fn same_full_manual_documents_as_legacy_and_no_auto_fallback() {
    let v: Value = serde_json::from_str(include_str!("fixtures/happ-manual/legacy.json")).unwrap();
    let defaults = &v["defaults"];
    let catalog = &v["catalog"];
    let settings = ApprovedManualHappSettings {
        sni: field(defaults, "sni").into(),
        fingerprint: field(defaults, "fingerprint").into(),
        flow: field(defaults, "flow").into(),
        user_facing: serde_json::from_value(catalog["userFacing"].clone()).unwrap(),
        subscriptions: serde_json::from_value(catalog["subscriptions"].clone()).unwrap(),
    };
    let mut rows = v["endpoints"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| AssignedEndpoint {
            id: field(row, "id").into(),
            label: field(row, "label").into(),
            kind: field(row, "kind").into(),
            address: field(row, "address").into(),
            profile_id: field(row, "profile_id").into(),
            port: row["port"].as_i64().unwrap() as i32,
            sort_order: 0,
            enabled: row["enabled"].as_bool().unwrap(),
            config: row["config"].clone(),
        })
        .collect::<Vec<_>>();
    let uuid = field(&v, "uuid");
    let manual = manual_profiles_without_auto(&rows, uuid, &settings).unwrap();
    assert_eq!(
        json!(happ_json_document(PreparedAuto::NoEligibleRelay, manual).unwrap()),
        v["docs"]
    );
    rows[0].config["public_catalog"] = json!(true);
    assert!(matches!(
        manual_profiles_without_auto(&rows, uuid, &settings),
        Err(ManualHappNotReady::AuthoritativeAutoRequired)
    ));
}

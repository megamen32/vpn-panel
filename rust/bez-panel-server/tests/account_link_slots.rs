use bez_panel_server::{
    account_link_slots::{link_slots, ApprovedSlotEndpoint, ApprovedSlotSettings},
    subscription_vless::VlessDefaults,
};
use serde_json::{json, Value};

#[test]
fn legacy_node_slots_match_with_ordered_query_and_approved_catalog() {
    let fixture: Value =
        serde_json::from_str(include_str!("account_link_slots_node_fixture.json")).unwrap();
    let endpoints = fixture["source"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| ApprovedSlotEndpoint {
            id: row["id"].as_str().unwrap(),
            label: row["label"].as_str().unwrap(),
            address: row["address"].as_str().unwrap(),
            port: row["port"].as_u64().unwrap() as u16,
            kind: row["kind"].as_str().unwrap(),
            enabled: row["enabled"].as_bool().unwrap(),
            sort_order: row["sort_order"].as_i64().unwrap() as i32,
            config: &row["config"],
            query: row["query"]
                .as_array()
                .unwrap()
                .iter()
                .map(|pair| (pair[0].as_str().unwrap(), pair[1].as_str().unwrap()))
                .collect(),
        })
        .collect::<Vec<_>>();
    let order = fixture["endpointOrder"]
        .as_array()
        .unwrap()
        .iter()
        .map(|id| id.as_str().unwrap())
        .collect::<Vec<_>>();
    // This differential qualifies only the lower-case ASCII fixture IDs,
    // where the supplied ordering and the Test Node locale coincide.
    let settings = ApprovedSlotSettings {
        built_in_order: &order,
        defaults: VlessDefaults {
            flow: fixture["defaults"]["flow"].as_str().unwrap(),
            sni: fixture["defaults"]["sni"].as_str().unwrap(),
            fingerprint: fixture["defaults"]["fingerprint"].as_str().unwrap(),
            fragment: None,
        },
        locale_order: str::cmp,
    };
    let slots = link_slots(&endpoints, fixture["uuid"].as_str().unwrap(), &settings);
    let observed = slots.iter().map(|slot| {
        let view = slot.view().unwrap();
        assert_eq!(view.reported_available, slot.url().is_some());
        json!({"id":slot.id(),"label":view.label,"available":view.reported_available,"reason":view.reason,"url":slot.url()})
    }).collect::<Vec<_>>();
    assert_eq!(json!(observed), fixture["expected"]);
}

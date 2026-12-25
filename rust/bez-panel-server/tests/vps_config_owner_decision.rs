//! Pure VPS ownership/compatibility contract; no real config is opened.
use bez_panel_server::vps_config_owner_decision::{plan_vps_change, Change, OwnerEvidence, Reject};
use serde_json::{json, Value};

const FIRST: [u8; 32] = [1; 32];
const NEXT: [u8; 32] = [2; 32];
fn permit(expected: [u8; 32], observed: [u8; 32]) -> OwnerEvidence {
    OwnerEvidence::VerifiedNativeExclusive { expected, observed }
}
fn fixture() -> Value {
    json!({
        "vps_list": [
            {"id":"one","host":"one.example","label":"One","port":22,"username":"u",
             "password":"fixture-password","private_key":"fixture-private",
             "passphrase":"fixture-passphrase","new_unknown":{"array":[true,null,"x"]}},
            {"id":"two","host":"two.example","label":"Two","port":222}
        ],
        "vps":{"host":"old.example","label":"Legacy","port":55,"password":"fixture-old"},
        "nodes":[{"id":"fixture","private_key":"fixture-not-real","unparsed_extra":true}],
        "happ":{"auth_key":"fixture-not-a-token"},
        "unknown_root":{"n":3,"s":"literal"}
    })
}
fn rejected(raw: &Value, change: Change, request: Value, owner: OwnerEvidence) -> Reject {
    plan_vps_change(raw, change, &request, owner)
        .err()
        .expect("expected rejection")
}
fn committed(raw: &Value, change: Change, request: Value) -> (Value, Value) {
    let owner = permit(FIRST, FIRST);
    let p = plan_vps_change(raw, change, &request, owner).expect("plan");
    let response = p.response().clone();
    (
        p.candidate_for_commit(owner)
            .expect("fresh")
            .expect("change"),
        response,
    )
}
fn unchanged_root(raw: &Value, next: &Value) {
    let mut before = raw.clone();
    let mut after = next.clone();
    before.as_object_mut().unwrap().remove("vps_list");
    after.as_object_mut().unwrap().remove("vps_list");
    assert_eq!(before, after);
}

#[test]
fn legacy_and_stale_authority_never_yield_a_candidate() {
    let raw = fixture();
    let request = json!({"host":"new.example","label":"New"});
    assert_eq!(
        rejected(
            &raw,
            Change::Create,
            request.clone(),
            OwnerEvidence::LegacyOrUnknown
        )
        .status,
        409
    );
    assert_eq!(
        rejected(&raw, Change::Create, request.clone(), permit(FIRST, NEXT)).status,
        409
    );
    let p = plan_vps_change(&raw, Change::Create, &request, permit(FIRST, FIRST)).unwrap();
    assert_eq!(
        p.candidate_for_commit(permit(NEXT, NEXT))
            .err()
            .unwrap()
            .status,
        409
    );
    let p = plan_vps_change(&raw, Change::Create, &request, permit(FIRST, FIRST)).unwrap();
    assert_eq!(
        p.candidate_for_commit(OwnerEvidence::LegacyOrUnknown)
            .err()
            .unwrap()
            .status,
        409
    );
    assert_eq!(raw["vps_list"].as_array().unwrap().len(), 2);
}
#[test]
fn create_defaults_js_utf16_id_and_duplicate_check_match_node() {
    let raw = fixture();
    let (next, response) = committed(
        &raw,
        Change::Create,
        json!({"host":"A😀.B","label":"New","port":0,"username":""}),
    );
    unchanged_root(&raw, &next);
    assert_eq!(response, json!({"ok":true,"id":"a---b"}));
    assert_eq!(
        next["vps_list"][2],
        json!({"id":"a---b","host":"A😀.B","label":"New",
        "port":22,"username":"root","password":"","private_key":"","passphrase":""})
    );
    let e = rejected(
        &next,
        Change::Create,
        json!({"host":"A---B","label":"Duplicate"}),
        permit(FIRST, FIRST),
    );
    assert_eq!(
        (e.status, e.message),
        (400, "VPS with this host already exists")
    );
}
#[test]
fn update_keeps_id_and_untouched_raw_secret_fields() {
    let raw = fixture();
    let (next, response) = committed(
        &raw,
        Change::Update,
        json!({"id":"one","host":"new.example",
        "label":"","port":0,"username":"","password":"","passphrase":"ignore this"}),
    );
    unchanged_root(&raw, &next);
    assert_eq!(response, json!({"ok":true}));
    let mut expected = raw["vps_list"][0].clone();
    expected["host"] = json!("new.example");
    expected["password"] = json!("");
    assert_eq!(next["vps_list"][0], expected);
    assert_eq!(next["vps_list"][1], raw["vps_list"][1]);
    let (next, _) = committed(&next, Change::Update, json!({"id":"one","private_key":""}));
    assert_eq!(next["vps_list"][0]["private_key"], "");
    assert_eq!(next["vps_list"][0]["passphrase"], "fixture-passphrase");
}
#[test]
fn delete_checks_missing_id_unknown_and_last_vps() {
    let raw = fixture();
    for (req, status, message) in [
        (json!({}), 400, "VPS id is required"),
        (json!({"id":"missing"}), 404, "VPS not found"),
    ] {
        let e = rejected(&raw, Change::Delete, req, permit(FIRST, FIRST));
        assert_eq!((e.status, e.message), (status, message));
    }
    let (next, response) = committed(&raw, Change::Delete, json!({"id":"one"}));
    assert_eq!(response, json!({"ok":true}));
    unchanged_root(&raw, &next);
    assert_eq!(next["vps_list"], json!([raw["vps_list"][1].clone()]));
    let e = rejected(
        &next,
        Change::Delete,
        json!({"id":"two"}),
        permit(FIRST, FIRST),
    );
    assert_eq!((e.status, e.message), (400, "Cannot delete the last VPS"));
}
#[test]
fn legacy_migration_is_explicit_and_never_uses_a_stale_snapshot() {
    let mut raw = fixture();
    let p = plan_vps_change(
        &raw,
        Change::MigrateLegacy,
        &json!({}),
        permit(FIRST, FIRST),
    )
    .unwrap();
    assert!(p
        .candidate_for_commit(permit(FIRST, FIRST))
        .unwrap()
        .is_none());
    raw["vps_list"] = json!([]);
    let (next, _) = committed(&raw, Change::MigrateLegacy, json!({}));
    unchanged_root(&raw, &next);
    assert_eq!(
        next["vps_list"][0],
        json!({"id":"old-example","host":"old.example",
        "port":55,"username":"root","password":"fixture-old","private_key":"","passphrase":"","label":"Legacy"})
    );
    let p = plan_vps_change(
        &next,
        Change::MigrateLegacy,
        &json!({}),
        permit(FIRST, FIRST),
    )
    .unwrap();
    assert!(p
        .candidate_for_commit(permit(FIRST, FIRST))
        .unwrap()
        .is_none());
}
#[test]
fn rejects_malformed_payloads_without_echoing_credentials() {
    let raw = fixture();
    let owner = permit(FIRST, FIRST);
    for kind in [Change::Create, Change::Update] {
        let e = rejected(
            &raw,
            kind,
            json!({"id":"one","host":"new","label":"new","port":"bad","password":"fixture-only"}),
            owner,
        );
        assert_eq!(e.status, 400);
        assert!(!e.message.contains("fixture-only"));
    }
    let e = rejected(&raw, Change::Create, json!({"host":"","label":"x"}), owner);
    assert_eq!((e.status, e.message), (400, "Host and label are required"));
}

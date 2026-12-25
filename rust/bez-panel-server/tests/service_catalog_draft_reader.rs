#![cfg(feature = "subscription-pg-sqlx")]

use bez_panel_server::service_catalog_draft_reader::{
    read_draft_service_catalog, DraftCatalogError,
};
use serde_json::{json, Value};
use std::fs;

fn draft() -> Value {
    json!({
        "schemaVersion": 2, "updatedAt": "2024-02-29T11:22:33.123Z", "description": "catalog",
        "services": [{
            "id": "test", "label": "Пример", "probeUrl": "https://example.test/ready", "enabled": true,
            "domains": [{"match":"suffix", "value":"example.test"}], "workIn":"both",
            "routeTo":{"kind":"vps-pool","allowedVpsIds":["not-active-yet"],"onNoHealthyTarget":"servfail"}
        }],
        "extra": ["unchanged"]
    })
}

#[test]
fn explicit_disk_candidate_selects_saved_or_approved_fallback_only_for_enoent() {
    let dir = std::env::temp_dir().join(format!("bez-panel-draft-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let path = dir.join("draft.json");
    let fallback = draft();
    let absent = read_draft_service_catalog(&path, || Ok(fallback.clone())).unwrap();
    assert!(!absent.persisted());
    assert_eq!(absent.catalog(), &fallback);

    fs::write(&path, fallback.to_string()).unwrap();
    let saved = read_draft_service_catalog(&path, || panic!("saved draft must win")).unwrap();
    assert!(saved.persisted());
    assert_eq!(saved.catalog(), &fallback);

    for (field, bad) in [
        ("updatedAt", json!("07/19/2026")),
        ("description", json!(" ")),
    ] {
        let mut changed = draft();
        changed[field] = bad;
        fs::write(&path, changed.to_string()).unwrap();
        let err =
            read_draft_service_catalog(&path, || panic!("no malformed fallback")).unwrap_err();
        assert_eq!(
            err,
            if field == "updatedAt" {
                DraftCatalogError::UnsupportedRevisionFormat
            } else {
                DraftCatalogError::InvalidCatalog
            }
        );
    }
    for revision in ["2024-02-29", "2024-02-29T11:22:33Z"] {
        let mut candidate = draft();
        candidate["updatedAt"] = json!(revision);
        fs::write(&path, candidate.to_string()).unwrap();
        assert_eq!(
            read_draft_service_catalog(&path, || panic!("no fallback"))
                .unwrap()
                .catalog(),
            &candidate
        );
    }
    for (field, bad) in [
        ("label", json!(null)),
        ("restriction", json!("  ")),
        ("enabled", json!(null)),
        (
            "domains",
            json!([{"match":"suffix","value":"Not-Normalized.test"}]),
        ),
        ("routeTo", json!({"kind":"direct","extra":true})),
        (
            "routeTo",
            json!({"kind":"vps-pool","allowedVpsIds":["dupe","dupe"],"onNoHealthyTarget":"direct"}),
        ),
    ] {
        let mut changed = draft();
        changed["services"][0][field] = bad;
        fs::write(&path, changed.to_string()).unwrap();
        assert_eq!(
            read_draft_service_catalog(&path, || panic!("no fallback")).unwrap_err(),
            DraftCatalogError::InvalidCatalog
        );
    }
    let mut changed = draft();
    changed["services"][0]["probeUrl"] = json!("http://example.test/");
    fs::write(&path, changed.to_string()).unwrap();
    assert_eq!(
        read_draft_service_catalog(&path, || panic!("no malformed fallback")).unwrap_err(),
        DraftCatalogError::InvalidCatalog
    );
    fs::write(&path, "{").unwrap();
    assert_eq!(
        read_draft_service_catalog(&path, || panic!("no malformed fallback")).unwrap_err(),
        DraftCatalogError::InvalidJson
    );
    assert_eq!(
        read_draft_service_catalog(&dir, || panic!("no read error fallback")).unwrap_err(),
        DraftCatalogError::ReadFailed
    );
    assert_eq!(
        read_draft_service_catalog(&dir.join("absent"), || Err(
            DraftCatalogError::FallbackUnavailable
        ))
        .unwrap_err(),
        DraftCatalogError::FallbackUnavailable
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn legacy_draft_compiler_is_only_used_for_missing_draft() {
    use bez_panel_server::service_catalog_draft_reader::{
        read_draft_with_legacy_catalog, LegacyServiceCompilePools,
    };
    let dir = std::env::temp_dir().join(format!("bez-panel-legacy-draft-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let path = dir.join("draft.json");
    let pools = LegacyServiceCompilePools {
        default_pool_ids: &["two", "one"],
        local_pool_ids: &["local"],
        vusa_pool_ids: &["specific"],
    };
    let legacy = json!({
        "schemaVersion": 1, "updatedAt": "2024-02-29", "description": "legacy π",
        "services": [
            {"id":"monitor", "label":"Monitor", "probeUrl":"https://example.test/m", "restriction":"M", "route":"monitor", "domains":["watch.test"]},
            {"id":"proxy", "label":"Proxy", "probeUrl":"https://example.test/p", "restriction":"P", "route":"proxy", "domains":["beta.test","alpha.test"]},
            {"id":"vusa", "label":"US", "probeUrl":"https://example.test/u", "restriction":"U", "route":"vusa-proxy", "domains":["us.test"]},
            {"id":"local", "label":"LAN", "probeUrl":"https://example.test/l", "restriction":"L", "route":"local-proxy", "domains":["lan.test"]}
        ],
        "notProjected": true
    });
    let expected = json!({
        "schemaVersion":2, "updatedAt":"2024-02-29", "description":"legacy π",
        "services":[
            {"id":"monitor","label":"Monitor","probeUrl":"https://example.test/m","restriction":"M","enabled":true,"domains":[{"match":"suffix","value":"watch.test"}],"workIn":"lan-only","routeTo":{"kind":"direct"}},
            {"id":"proxy","label":"Proxy","probeUrl":"https://example.test/p","restriction":"P","enabled":true,"domains":[{"match":"suffix","value":"beta.test"},{"match":"suffix","value":"alpha.test"}],"workIn":"both","routeTo":{"kind":"vps-pool","allowedVpsIds":["two","one"],"onNoHealthyTarget":"servfail"}},
            {"id":"vusa","label":"US","probeUrl":"https://example.test/u","restriction":"U","enabled":true,"domains":[{"match":"suffix","value":"us.test"}],"workIn":"both","routeTo":{"kind":"vps-pool","allowedVpsIds":["specific"],"onNoHealthyTarget":"servfail"}},
            {"id":"local","label":"LAN","probeUrl":"https://example.test/l","restriction":"L","enabled":true,"domains":[{"match":"suffix","value":"lan.test"}],"workIn":"lan-only","routeTo":{"kind":"vps-pool","allowedVpsIds":["local"],"onNoHealthyTarget":"servfail"}}
        ]
    });
    assert_eq!(
        read_draft_with_legacy_catalog(&path, None, &pools).unwrap_err(),
        DraftCatalogError::FallbackUnavailable
    );
    let fallback = read_draft_with_legacy_catalog(&path, Some(&legacy), &pools).unwrap();
    assert!(!fallback.persisted());
    assert_eq!(fallback.catalog(), &expected);

    // Applying a malformed legacy projection or pool is rejected only when it is needed.
    let mut invalid = legacy.clone();
    invalid["services"][0]["route"] = json!("unknown");
    assert_eq!(
        read_draft_with_legacy_catalog(&path, Some(&invalid), &pools).unwrap_err(),
        DraftCatalogError::InvalidCatalog
    );
    let mut duplicate = legacy.clone();
    duplicate["services"][0]["domains"] = json!(["beta.test"]);
    assert_eq!(
        read_draft_with_legacy_catalog(&path, Some(&duplicate), &pools).unwrap_err(),
        DraftCatalogError::InvalidCatalog
    );
    let invalid_pools = LegacyServiceCompilePools {
        default_pool_ids: &[],
        ..pools
    };
    assert_eq!(
        read_draft_with_legacy_catalog(&path, Some(&legacy), &invalid_pools).unwrap_err(),
        DraftCatalogError::InvalidCatalog
    );
    fs::write(&path, draft().to_string()).unwrap();
    let saved = read_draft_with_legacy_catalog(&path, Some(&invalid), &invalid_pools).unwrap();
    assert!(saved.persisted());
    assert_eq!(saved.catalog(), &draft());
    fs::write(&path, "{").unwrap();
    assert_eq!(
        read_draft_with_legacy_catalog(&path, Some(&legacy), &pools).unwrap_err(),
        DraftCatalogError::InvalidJson
    );
    fs::remove_dir_all(dir).unwrap();
}

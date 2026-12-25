#![cfg(feature = "legacy-node-scrypt")]

use bez_panel_server::legacy_node_scrypt::verify_password;
use serde_json::Value;

#[test]
fn accepts_exact_envelopes_created_by_the_existing_node_writer() {
    let fixtures: Value = serde_json::from_str(include_str!("fixtures/legacy-node-scrypt.json")).unwrap();
    for fixture in fixtures.as_array().unwrap() {
        let password = fixture["syntheticPassword"].as_str().unwrap();
        let record = fixture["nodeEnvelope"].as_str().unwrap();
        assert_eq!(verify_password(password, record), Ok(true));
        assert_eq!(verify_password(fixture["otherSyntheticPassword"].as_str().unwrap(), record), Ok(false));

        // The salt text is passed to the existing KDF verbatim. Hex case for
        // the stored comparison bytes is losslessly interchangeable.
        let (prefix, key) = record.rsplit_once('$').unwrap();
        assert_eq!(verify_password(password, &format!("{prefix}${}", key.to_ascii_uppercase())), Ok(true));
    }
}

#[test]
fn rejects_records_outside_the_normal_writer_envelope() {
    let fixture: Value = serde_json::from_str(include_str!("fixtures/legacy-node-scrypt.json")).unwrap();
    let record = fixture[0]["nodeEnvelope"].as_str().unwrap();
    for unsupported in [
        "".to_owned(),
        record.replacen("scrypt", "other", 1),
        record.to_owned() + "$extra",
        record[..record.len() - 2].to_owned(),
        format!("scrypt$not-canonical${}", "00".repeat(64)),
        format!("scrypt${}${}", "00".repeat(16), "zz".repeat(64)),
    ] {
        assert_eq!(verify_password("fixture-only", &unsupported), Ok(false));
    }
}

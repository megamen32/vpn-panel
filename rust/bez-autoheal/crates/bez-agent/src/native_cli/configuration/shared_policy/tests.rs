use super::*;

fn fixture() -> PathBuf {
    let root = std::env::temp_dir().join(format!(
        "bez-shared-policy-{}-{}",
        std::process::id(),
        secure_token().unwrap()
    ));
    fs::create_dir(&root).unwrap();
    write(&root, "config.json", &json!({}));
    write(
        &root,
        "site-routing.json",
        &json!({"schema":2,"siteOverrides":{"example.org":"direct","bank.example":"direct"},"groupOverrides":{}}),
    );
    root
}
fn write(root: &Path, name: &str, value: &Value) {
    fs::write(root.join(name), serde_json::to_vec(value).unwrap()).unwrap();
}
fn owner(active: bool) -> Value {
    json!({"bezRecommendations":{},"sharedPolicy":{"allowed":true,"active":active}})
}
fn choice(enabled: bool) -> Value {
    json!({"enabled":enabled,"privateSites":["bank.example"],"privateGroups":[]})
}
fn never(_: &[u8]) -> Result<()> {
    panic!("nothing to send")
}

#[test]
fn a_friend_neither_sends_nor_can_switch_sending_on() {
    let root = fixture();
    assert!(!share_after_sync(&root, &json!({}), never).unwrap());
    assert!(!root.join(FILE).exists());
    assert!(set_sharing(&root, &choice(true)).is_err());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn the_owner_sends_changes_once_and_without_private_sites() {
    let root = fixture();
    assert!(!share_after_sync(&root, &owner(false), never).unwrap());
    let status = set_sharing(&root, &choice(true)).unwrap();
    assert_eq!(
        status["sites"],
        json!([{"host":"bank.example","route":"direct","shared":false},{"host":"example.org","route":"direct","shared":true}])
    );
    let incomplete =
        json!({"bezRecommendations":null,"sharedPolicy":{"allowed":true,"active":false}});
    assert!(!share_after_sync(&root, &incomplete, never).unwrap());
    let mut body = Vec::new();
    assert!(share_after_sync(&root, &owner(false), |sent| {
        body = sent.to_vec();
        Ok(())
    })
    .unwrap());
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap(),
        json!({"sites":{"example.org":"direct"},"groups":[]})
    );
    assert!(!share_after_sync(&root, &owner(true), never).unwrap());
    write(
        &root,
        "site-routing.json",
        &json!({"schema":2,"siteOverrides":{"new.example":"proxy"},"groupOverrides":{}}),
    );
    assert!(share_after_sync(&root, &owner(true), |_| Ok(())).unwrap());
    set_sharing(&root, &choice(false)).unwrap();
    assert!(!share_after_sync(&root, &owner(false), never).unwrap());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn a_failed_sending_is_shown_and_repeated() {
    let root = fixture();
    share_after_sync(&root, &owner(false), never).unwrap();
    set_sharing(&root, &choice(true)).unwrap();
    assert!(!share_after_sync(&root, &owner(true), |_| Err("offline".into())).unwrap());
    assert_eq!(sharing_status(&root).unwrap()["error"], "offline");
    assert!(share_after_sync(&root, &owner(true), |_| Ok(())).unwrap());
    assert!(sharing_status(&root).unwrap()["error"].is_null());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn what_the_owner_sends_reaches_a_friend_below_their_own_rules() {
    let (mac, friend) = (fixture(), fixture());
    write(
        &friend,
        "site-routing.json",
        &json!({"schema":2,"siteOverrides":{"example.org":"proxy"},"groupOverrides":{}}),
    );
    write(
        &mac,
        "site-routing.json",
        &json!({"schema":2,"siteOverrides":{"example.org":"direct","new.example":"direct"},"groupOverrides":{}}),
    );
    share_after_sync(&mac, &owner(false), never).unwrap();
    set_sharing(&mac, &choice(true)).unwrap();
    let mut body = json!({});
    share_after_sync(&mac, &owner(false), |sent| {
        body = serde_json::from_slice(sent)?;
        Ok(())
    })
    .unwrap();
    body["schema"] = json!(2);
    body["revision"] = json!("2099-01-01.1");
    // What a synchronisation stores; how it is applied has its own tests.
    write(&friend, "recommended-policy.json", &body);
    assert_eq!(
        serde_json::to_value(merged_site_policy(&friend).unwrap()).unwrap()["sites"],
        json!({"example.org":"proxy","new.example":"direct"})
    );
    fs::remove_dir_all(mac).unwrap();
    fs::remove_dir_all(friend).unwrap();
}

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
const ID: &str = "K7QM-4TXD-9R2H";
fn panel(active: bool) -> Value {
    json!({"bezRecommendations":{},"sharedPolicy":{"id":ID,"active":active}})
}
fn choice(enabled: bool) -> Value {
    json!({"enabled":enabled,"name":" Аня ","privateSites":["bank.example"],"privateGroups":[]})
}
fn never(_: Option<&[u8]>) -> Result<()> {
    panic!("nothing to send")
}

#[test]
fn nothing_leaves_until_the_person_switches_sharing_on() {
    let root = fixture();
    let sync = |answer: &Value| share_after_sync(&root, answer, never).unwrap();
    assert_eq!(sync(&json!({})), Step::Nothing);
    assert!(!root.join(FILE).exists());
    assert_eq!(sync(&panel(false)), Step::Nothing);
    let status = sharing_status(&root).unwrap();
    assert_eq!(status["id"], ID);
    assert_eq!(status["enabled"], false);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn changes_are_sent_once_without_private_sites_and_taken_back() {
    let root = fixture();
    share_after_sync(&root, &panel(false), never).unwrap();
    let status = set_sharing(&root, &choice(true)).unwrap();
    assert_eq!(
        status["sites"],
        json!([{"host":"bank.example","route":"direct","shared":false},{"host":"example.org","route":"direct","shared":true}])
    );
    let incomplete = json!({"bezRecommendations":null,"sharedPolicy":{"id":ID,"active":false}});
    assert_eq!(
        share_after_sync(&root, &incomplete, never).unwrap(),
        Step::Nothing
    );
    let mut body = Vec::new();
    let sent = share_after_sync(&root, &panel(false), |sent| {
        body = sent.unwrap().to_vec();
        Ok(())
    });
    assert_eq!(sent.unwrap(), Step::Send);
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap(),
        json!({"name":"Аня","sites":{"example.org":"direct"},"groups":[]})
    );
    let quiet = |active| share_after_sync(&root, &panel(active), never).unwrap();
    assert_eq!(quiet(true), Step::Nothing);
    write(
        &root,
        "site-routing.json",
        &json!({"schema":2,"siteOverrides":{"new.example":"proxy"},"groupOverrides":{}}),
    );
    assert_eq!(
        share_after_sync(&root, &panel(true), |_| Ok(())).unwrap(),
        Step::Send
    );
    set_sharing(&root, &choice(false)).unwrap();
    let taken = share_after_sync(&root, &panel(true), |sent| {
        assert!(sent.is_none());
        Ok(())
    });
    assert_eq!(taken.unwrap(), Step::Withdraw);
    assert_eq!(quiet(false), Step::Nothing);
    // Another computer of this person shares: it is not disturbed.
    assert_eq!(quiet(true), Step::Nothing);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn a_failed_sending_is_shown_and_repeated() {
    let root = fixture();
    set_sharing(&root, &choice(true)).unwrap();
    let failed = share_after_sync(&root, &panel(true), |_| Err("offline".into()));
    assert_eq!(failed.unwrap(), Step::Nothing);
    assert_eq!(sharing_status(&root).unwrap()["error"], "offline");
    share_after_sync(&root, &panel(true), |_| Ok(())).unwrap();
    assert!(sharing_status(&root).unwrap()["error"].is_null());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn a_new_account_starts_without_the_receipt_of_the_old_one() {
    let root = fixture();
    let other = |active: bool| json!({"bezRecommendations":{},"sharedPolicy":{"id":"0000-0000-0001","active":active}});
    set_sharing(&root, &choice(true)).unwrap();
    share_after_sync(&root, &panel(false), |_| Ok(())).unwrap();
    // The same rules are owed to the new account too.
    let sent = share_after_sync(&root, &other(true), |sent| {
        assert!(sent.is_some());
        Ok(())
    });
    assert_eq!(sent.unwrap(), Step::Send);
    set_sharing(&root, &choice(false)).unwrap();
    // What the first account gives out was not sent by it from here.
    assert_eq!(
        share_after_sync(&root, &panel(true), never).unwrap(),
        Step::Nothing
    );
    fs::remove_dir_all(root).unwrap();
}

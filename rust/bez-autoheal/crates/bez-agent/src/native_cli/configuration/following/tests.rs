use super::*;
use bez_platform::policy::follow::Publication;
use std::cell::Cell;

const ID: &str = "K7QM-4TXD-9R2H";

fn fixture(own: Value) -> PathBuf {
    let root = std::env::temp_dir().join(format!(
        "bez-following-{}-{}",
        std::process::id(),
        secure_token().unwrap()
    ));
    fs::create_dir(&root).unwrap();
    write(&root, "config.json", &json!({}));
    write(
        &root,
        "recommended-policy.json",
        &json!({"schema":2,"revision":"2026-12-01.1","sites":{"panel.example":"direct"},"groups":[]}),
    );
    write(
        &root,
        "site-routing.json",
        &json!({"schema":2,"siteOverrides":own,"groupOverrides":{}}),
    );
    root
}
fn write(root: &Path, name: &str, value: &Value) {
    fs::write(root.join(name), serde_json::to_vec(value).unwrap()).unwrap();
}
fn author() -> Author {
    Author::read(ID, Some("https://vpn.example")).unwrap()
}
fn says(sites: Value) -> impl FnOnce(&Author) -> Answer {
    move |author| {
        Answer::Found(Publication {
            id: author.id.clone(),
            name: Some("Аня".into()),
            revision: 1,
            policy: serde_json::from_value(json!({"sites":sites,"groups":[]})).unwrap(),
        })
    }
}
fn sites_of(root: &Path) -> Value {
    serde_json::to_value(merged_site_policy(root).unwrap()).unwrap()["sites"].clone()
}
fn fine(_: &Path) -> Result<String> {
    Ok(String::new())
}

#[test]
fn own_rules_stand_above_the_author_and_unfollowing_returns_everything() {
    let root = fixture(json!({"example.org":"proxy"}));
    let before = sites_of(&root);
    let status = start_with(
        &root,
        author(),
        says(json!({"example.org":"direct","new.example":"direct"})),
        fine,
    )
    .unwrap();
    assert_eq!(status["author"], ID);
    assert_eq!(status["name"], "Аня");
    assert_eq!(following(&root).unwrap(), Some(author().id));
    assert_eq!(
        sites_of(&root),
        json!({"example.org":"proxy","new.example":"direct","panel.example":"direct"})
    );
    // The rules of the author are not shared further.
    assert_eq!(
        serde_json::to_value(groups::own(&root).unwrap()).unwrap()["sites"],
        before
    );
    assert!(stop_with(&root, fine).unwrap()["author"].is_null());
    assert_eq!(sites_of(&root), before);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn an_offered_author_is_followed_until_the_person_unfollows() {
    let root = fixture(json!({"example.org":"proxy"}));
    let before = sites_of(&root);
    let home = Some("https://vpn.example");
    let offer = json!({"defaultAuthor":ID,"sharedPolicy":{"id":"0000-0000-0001"}});
    let own = json!({"defaultAuthor":ID,"sharedPolicy":{"id":ID}});
    offer_with(&root, &own, home, fine).unwrap();
    assert!(following(&root).unwrap().is_none());

    offer_with(&root, &offer, home, fine).unwrap();
    let rules = json!({"example.org":"direct","new.example":"direct"});
    sync_with(&root, says(rules), fine).unwrap();
    assert_eq!(following_status(&root).unwrap()["byDefault"], true);
    assert_eq!(
        sites_of(&root),
        json!({"example.org":"proxy","new.example":"direct","panel.example":"direct"})
    );
    // A panel without the setting takes its offer back.
    offer_with(&root, &json!({}), home, fine).unwrap();
    assert_eq!(sites_of(&root), before);

    offer_with(&root, &offer, home, fine).unwrap();
    stop_with(&root, fine).unwrap();
    offer_with(&root, &offer, home, |_| panic!("nothing changes")).unwrap();
    assert!(following(&root).unwrap().is_none());
    assert_eq!(sites_of(&root), before);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn a_changed_group_of_the_author_does_not_break_unfollowing() {
    let root = fixture(json!({}));
    let group = |country: &str| json!({"id":"work","name":"Work","domains":["work.example"],"country":country,"strategy":"leastping"});
    let policy = json!({"sites":{},"groups":[group("de")]});
    let found = |author: &Author| {
        Answer::Found(Publication {
            id: author.id.clone(),
            name: None,
            revision: 1,
            policy: serde_json::from_value(policy.clone()).unwrap(),
        })
    };
    start_with(&root, author(), found, fine).unwrap();
    write(
        &root,
        "site-routing.json",
        &json!({"schema":2,"siteOverrides":{},"groupOverrides":{"work":{"owned":false,"values":{"country":"us"}}}}),
    );
    let country = |policy: sites::SitePolicy| {
        policy
            .groups
            .first()
            .map(|group| group.country.as_str().to_owned())
    };
    assert_eq!(
        country(merged_site_policy(&root).unwrap()).as_deref(),
        Some("us")
    );
    assert!(groups::own(&root).unwrap().groups.is_empty());
    stop_with(&root, fine).unwrap();
    assert!(merged_site_policy(&root).unwrap().groups.is_empty());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn a_synchronisation_restarts_routes_only_for_new_rules_and_keeps_old_ones() {
    let root = fixture(json!({}));
    let restarts = Cell::new(0);
    let count = |_: &Path| {
        restarts.set(restarts.get() + 1);
        Ok(String::new())
    };
    sync_with(&root, |_| panic!("nobody is followed"), count).unwrap();
    let rules = json!({"new.example":"direct","panel.example":"proxy"});
    start_with(&root, author(), says(rules.clone()), count).unwrap();
    sync_with(&root, says(rules.clone()), count).unwrap();
    assert_eq!(restarts.get(), 1);

    for answer in [Answer::Unknown, Answer::Failed("нет связи".into())] {
        sync_with(&root, |_| answer, count).unwrap();
        assert_eq!(sites_of(&root), rules);
    }
    assert_eq!(following_status(&root).unwrap()["error"], "нет связи");
    assert_eq!(restarts.get(), 1);

    // Rules that the engine does not take leave the earlier ones in force.
    let refuse = |_: &Path| Err("engine refused".into());
    sync_with(&root, says(json!({"bad.example":"proxy"})), refuse).unwrap();
    assert_eq!(sites_of(&root), rules);
    let shown = following_status(&root).unwrap()["error"].to_string();
    assert!(shown.contains("engine refused"), "{shown}");
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn following_again_an_author_who_stopped_keeps_the_rules() {
    let root = fixture(json!({}));
    let rules = json!({"new.example":"direct","panel.example":"proxy"});
    start_with(&root, author(), says(rules.clone()), fine).unwrap();
    let stopped = |author: &Author| {
        Answer::Found(Publication {
            id: author.id.clone(),
            name: None,
            revision: 2,
            policy: None,
        })
    };
    let status = start_with(&root, author(), stopped, fine).unwrap();
    assert_eq!(status["active"], false);
    assert_eq!(sites_of(&root), rules);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn a_domain_in_an_own_group_is_not_taken_by_a_site_rule_of_the_author() {
    let root = fixture(json!({}));
    let group = json!({"id":"work","name":"Work","domains":["work.example"],"country":"us","strategy":"leastping"});
    write(
        &root,
        "site-routing.json",
        &json!({"schema":2,"siteOverrides":{},"groupOverrides":{"work":{"owned":true,"values":group}}}),
    );
    // The panel has a group with the same ID and domain: that changes nothing.
    write(
        &root,
        "recommended-policy.json",
        &json!({"schema":2,"revision":"2026-12-01.1","sites":{"panel.example":"direct"},"groups":[group]}),
    );
    let rules = json!({"work.example":"direct","new.example":"direct"});
    start_with(&root, author(), says(rules), fine).unwrap();
    assert_eq!(
        sites_of(&root),
        json!({"new.example":"direct","panel.example":"direct"})
    );
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn a_site_of_the_author_enters_an_own_group_and_comes_back_after_it() {
    let root = fixture(json!({}));
    let rules = json!({"work.example":"direct","new.example":"direct"});
    start_with(&root, author(), says(rules), fine).unwrap();
    let followed = sites_of(&root);
    let group = json!({"id":"work","name":"Work","domains":["work.example"],"country":"us","strategy":"leastping"});
    let put = |sites: &Value, groups: Value| {
        let wanted = json!({"sites":sites,"groups":groups});
        super::site_policy::write_site_policy_with(&root, &wanted, |_| Ok(false), fine).unwrap();
        sites_of(&root)
    };
    let own = || optional_json(&root.join("site-routing.json"), json!({})).unwrap();

    // The page sends all the rules it has shown, so the author's one is there.
    let hidden = put(&followed, json!([group]));
    assert_eq!(
        hidden,
        json!({"new.example":"direct","panel.example":"direct"})
    );
    assert_eq!(own()["siteOverrides"], json!({}));
    assert_eq!(put(&hidden, json!([])), followed);
    assert_eq!(own()["siteOverrides"], json!({}));

    // A rule of this person for the single site stays above their own group,
    // also when the author says the same.
    put(&followed, json!([group]));
    assert_eq!(put(&followed, json!([group])), followed);
    assert_eq!(own()["siteOverrides"], json!({"work.example":"direct"}));
    assert_eq!(put(&hidden, json!([group])), hidden);
    assert_eq!(own()["siteOverrides"], json!({}));
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn a_wrong_id_and_the_own_one_are_not_followed() {
    let root = fixture(json!({}));
    let unknown = start_with(&root, author(), |_| Answer::Unknown, fine).unwrap_err();
    assert_eq!(unknown.to_string(), UNKNOWN);
    assert!(following(&root).unwrap().is_none());
    write(&root, "shared-policy.json", &json!({ "id": ID }));
    let own = start_with(&root, author(), |_| panic!("not asked"), fine);
    assert!(own.unwrap_err().to_string().contains("собственный"));
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn the_answer_of_the_site_is_taken_whole_or_refused() {
    let answer =
        |status: &str, body: Value| heard(&format!("HTTP/2 {status}\r\na: b\r\n\r\n{body}"));
    let body = |sites: Value| json!({"id":ID,"name":null,"revision":3,"policy":{"sites":sites,"groups":[]}});
    assert!(matches!(
        answer("200", body(json!({"a.example":"direct"}))),
        Answer::Found(found) if found.revision == 3
    ));
    assert_eq!(answer("404", json!({})), Answer::Unknown);
    for bad in [
        answer("200", body(json!({"a.example":"somewhere"}))),
        answer("200", json!("<html>")),
        answer("502", json!({})),
    ] {
        assert!(matches!(bad, Answer::Failed(_)));
    }
}

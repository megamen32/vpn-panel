use super::*;

struct Home(PathBuf);
impl Drop for Home {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn home() -> Home {
    let root = std::env::temp_dir().join(format!(
        "bez-group-exits-{}-{}",
        std::process::id(),
        secure_token().unwrap()
    ));
    fs::create_dir(&root).unwrap();
    fs::write(
        root.join("site-routing.json"),
        json!({"schema":2,"siteOverrides":{},"groupOverrides":{"claude":{"owned":true,"values":{
            "id":"claude","name":"Claude","domains":["claude.ai"],"country":"auto",
            "strategy":"maxspeed","check":"claude","enabled":true}}}})
        .to_string(),
    )
    .unwrap();
    fs::write(root.join("state"), "mode=all\n").unwrap();
    fs::write(root.join("config-base.json"), config().to_string()).unwrap();
    Home(root)
}
fn config() -> Value {
    json!({"outbounds":[{"tag":"fi","protocol":"vless"},{"tag":"de","protocol":"vless"},
            {"tag":"direct","protocol":"freedom"}],
        "routing":{"rules":[],"balancers":[
            {"tag":"bez-all","selector":["fi","de"],"fallbackTag":"fi"},
            {"tag":"bez-user-claude","selector":["fi","de"],"fallbackTag":"fi"}]}})
}
fn shown(view: &Value, id: &str) -> Value {
    view.as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == id)
        .unwrap()
        .clone()
}

// Protects: an engine that starts anew goes to the picked server from its
// first moment, and a group without a pick keeps its own start.
#[test]
fn the_configuration_starts_a_picked_group_on_its_server() {
    let home = home();
    let groups = configuration::merged_site_policy(&home.0).unwrap();
    write(&home.0, &GroupExits::default().with("claude", Some("de"))).unwrap();
    let mut value = config();
    into_fallbacks(&home.0, &mut value, &groups).unwrap();
    assert_eq!(value["routing"]["balancers"][0]["fallbackTag"], "fi");
    assert_eq!(value["routing"]["balancers"][1]["fallbackTag"], "de");
}

#[test]
fn every_group_shows_its_own_choice_and_the_main_one_is_first() {
    let home = home();
    write(&home.0, &GroupExits::default().with("claude", Some("de"))).unwrap();
    let routes = [json!({"role":"Main","group":"bez-all","tag":"fi","verified":true})];
    let separate = view(&home.0, &config(), "auto-balanced", &routes);
    assert_eq!(separate[0]["id"], "main");
    assert_eq!(separate[0]["selected"], "auto");
    assert_eq!(separate[0]["active"], "fi");
    assert_eq!(separate[0]["allowed"], json!(["fi", "de"]));
    assert_eq!(shown(&separate, "claude")["selected"], "de");
    assert_eq!(shown(&separate, "claude")["why"]["code"], "manual");
    // A pick for everything, made by an earlier version.
    let common = view(&home.0, &config(), "fi", &[]);
    assert_eq!(common[0]["selected"], "fi");
    assert_eq!(shown(&common, "claude")["selected"], "fi");
}

#[test]
fn a_damaged_record_is_not_taken_for_an_automatic_choice() {
    let home = home();
    fs::write(home.0.join(FILE), "{\"schema\":1").unwrap();
    assert!(read(&home.0).is_err());
    write(&home.0, &GroupExits::default()).unwrap();
    assert!(!home.0.join(FILE).exists());
}

// Protects: the automatic choice refuses a group that stands on a foreign
// server, so a group without a pick must get back to one of its own.
#[test]
fn a_group_without_its_pick_returns_to_its_own_servers() {
    let mut config = config();
    config["routing"]["balancers"][1]["selector"] = json!(["fi"]);
    config["routing"]["rules"] =
        json!([{"type":"field","domain":["claude.ai"],"balancerTag":"bez-user-claude"}]);
    let back = |active| way_back(&config, "bez-user-claude", active);
    assert_eq!(back(Some("de")).as_deref(), Some("fi"));
    assert_eq!(back(Some("fi")), None);

    let home = home();
    let groups = configuration::merged_site_policy(&home.0).unwrap();
    write(&home.0, &GroupExits::default().with("claude", Some("de"))).unwrap();
    into_fallbacks(&home.0, &mut config, &groups).unwrap();
    assert_eq!(config["routing"]["balancers"][1]["fallbackTag"], "fi");
}

#[test]
fn a_main_pick_whose_server_is_gone_holds_nothing() {
    let home = home();
    fs::write(home.0.join("config.json"), config().to_string()).unwrap();
    let pick = |server| write(&home.0, &GroupExits::default().with(MAIN, Some(server))).unwrap();
    pick("de");
    assert_eq!(main_endpoint(&home.0, "auto"), "de");
    assert_eq!(listed(&home.0, "auto")[0]["selected"], "de");
    pick("gone");
    assert_eq!(main_endpoint(&home.0, "auto"), "auto");
    assert_eq!(listed(&home.0, "auto")[0]["selected"], "auto");
}

#[test]
fn an_old_round_does_not_speak_for_the_picks_of_now() {
    let mut old = json!({"bez-all":decision("fi"),"bez-user-claude":{"status":"keep"},
        "bez-user-ai":{"status":"keep"}});
    let picked = BTreeMap::from([("bez-user-claude".to_owned(), "de".to_owned())]);
    replace(old.as_object_mut().unwrap(), &picked);
    assert_eq!(
        old,
        json!({"bez-user-claude":decision("de"),"bez-user-ai":{"status":"keep"}})
    );
}

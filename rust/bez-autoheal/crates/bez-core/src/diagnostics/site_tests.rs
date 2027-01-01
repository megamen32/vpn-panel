use super::*;

fn server(id: &str, name: &str, country: &str, speed: Option<f64>) -> Server {
    Server {
        id: id.into(),
        name: name.into(),
        country: Some(country.into()),
        lane: Lane::Own,
        latency_ms: Some(100),
        speed_mbps: speed,
    }
}
fn healthy() -> Facts {
    Facts {
        host: "claude.ai".into(),
        running: true,
        automatic: true,
        way: Way::Vpn,
        author: Author::Profile,
        group: Some("Claude".into()),
        active: Some("fi".into()),
        servers: vec![
            server("fi", "Финляндия", "FI", Some(39.0)),
            server("us", "США", "US", Some(0.4)),
            server("de", "Германия", "DE", Some(30.0)),
        ],
        rounds: 10,
        reason: Some("Ближайший быстрый сервер".into()),
        opened: Some(Opened {
            code: Some(200),
            exit: 0,
            first_byte_ms: Some(480),
            download_mbps: None,
        }),
        seen_by_site: Some("FI".into()),
        seen_outside: Some("FI".into()),
        ..Facts::default()
    }
}
fn codes(facts: &Facts) -> Vec<Trouble> {
    diagnose(facts).problems.iter().map(|p| p.code).collect()
}
fn line(facts: &Facts, label: &str) -> Option<String> {
    let path = diagnose(facts).path;
    path.into_iter()
        .find(|line| line.label == label)
        .map(|line| line.text)
}

#[test]
fn a_group_at_the_home_router_is_not_judged_by_the_servers_of_the_computer() {
    let mut facts = healthy();
    facts.active = Some("router".into());
    (facts.rounds, facts.empty_rounds) = (99, 99);
    facts.router = HomeRouter {
        leads: true,
        why: Some("VPN держит роутер".into()),
    };
    let told = diagnose(&facts);
    assert_eq!(told.title, "claude.ai идёт через VPN домашнего роутера");
    assert_eq!(told.problems, []);
    assert_eq!(told.servers, []);
    assert_eq!(line(&facts, "Почему этот сервер"), None);
    assert_eq!(
        line(&facts, "Домашний роутер").as_deref(),
        Some("VPN держит роутер.")
    );
    facts.router.why = None;
    assert!(line(&facts, "Домашний роутер").is_some());
}

#[test]
fn a_router_that_does_not_lead_the_group_only_explains_itself() {
    let mut facts = healthy();
    assert_eq!(line(&facts, "Домашний роутер"), None);
    facts.router.why = Some("Роутер не ведёт через VPN: a.example".into());
    assert_eq!(
        diagnose(&facts).title,
        "claude.ai идёт через VPN, сервер «Финляндия»"
    );
    assert!(line(&facts, "Домашний роутер").is_some());
    assert_eq!(diagnose(&facts).servers.len(), 3);
}

/// The evening of 30.12.2026 on the Mac: nobody could say why Claude was slow.
#[test]
fn the_slow_claude_names_its_way_its_author_and_both_faults() {
    let mut facts = healthy();
    facts.active = Some("us".into());
    facts.rounds = 99;
    facts.empty_rounds = 99;
    facts.reason = Some("Проверка активного маршрута не завершена".into());
    facts.seen_by_site = Some("US".into());
    facts.seen_outside = Some("US".into());
    facts.speed_mbps = Some(0.4);
    for server in &mut facts.servers {
        server.lane = Lane::Taken;
    }
    let told = diagnose(&facts);
    assert_eq!(told.title, "claude.ai идёт через VPN, сервер «США»");
    assert_eq!(
        codes(&facts),
        [
            Trouble::SlowServer,
            Trouble::ChecksTakenOver,
            Trouble::NothingMeasured
        ]
    );
    assert_eq!(
        told.problems[0].detail,
        "Через «США» сейчас 0,4 Мбит/с, а через «Финляндия» обычно 39 Мбит/с."
    );
    assert!(told.problems[2]
        .detail
        .contains("подряд: 99 (всего за сутки 99)"));
    assert!(line(&facts, "Правило").unwrap().contains("«Claude»"));
    assert!(line(&facts, "Почему этот сервер")
        .unwrap()
        .contains("Не по скорости"));
    assert_eq!(told.servers[0].id, "us");
    assert_eq!(told.servers[1].latency_ms, None, "it was not its own");
}

#[test]
fn a_healthy_site_has_no_problems_and_tells_the_reason_of_the_choice() {
    let facts = healthy();
    assert_eq!(codes(&facts), []);
    assert_eq!(
        line(&facts, "Почему этот сервер").unwrap(),
        "Ближайший быстрый сервер."
    );
    assert!(as_text(&diagnose(&facts)).contains("Проблем не видно."));
}

#[test]
fn a_redirect_behind_the_server_is_told_only_when_both_countries_were_seen() {
    let mut facts = healthy();
    facts.seen_by_site = Some("US".into());
    assert_eq!(codes(&facts), [Trouble::LeavesElsewhere]);
    facts.seen_outside = None;
    assert_eq!(codes(&facts), []);
}

#[test]
fn a_server_chosen_by_hand_owes_no_comparison() {
    let mut facts = healthy();
    facts.automatic = false;
    facts.empty_rounds = facts.rounds;
    facts.servers[1].lane = Lane::Taken;
    assert_eq!(codes(&facts), []);
    assert!(line(&facts, "Почему этот сервер")
        .unwrap()
        .contains("выбрали вы"));
}

#[test]
fn a_direct_site_is_not_judged_by_the_servers() {
    let mut facts = healthy();
    facts.way = Way::Direct;
    facts.group = None;
    facts.author = Author::Default;
    facts.speed_mbps = Some(0.1);
    facts.empty_rounds = facts.rounds;
    facts.active = None;
    assert_eq!(codes(&facts), []);
    let told = diagnose(&facts);
    assert_eq!(told.title, "claude.ai идёт напрямую, без VPN");
    assert!(told.servers.is_empty());
}

#[test]
fn switched_off_nothing_is_claimed_about_the_present() {
    let mut facts = healthy();
    facts.running = false;
    facts.opened = None;
    assert_eq!(codes(&facts), [Trouble::Off]);
    assert_eq!(diagnose(&facts).title, "claude.ai пойдёт через VPN");
}

#[test]
fn every_way_not_to_open_has_its_own_words() {
    let mut facts = healthy();
    facts.opened = Some(Opened {
        exit: 28,
        ..Opened::default()
    });
    assert_eq!(codes(&facts), [Trouble::SiteSilent]);
    facts.opened = Some(Opened {
        code: Some(502),
        ..Opened::default()
    });
    assert_eq!(codes(&facts), [Trouble::SiteRefuses]);
    facts.opened = Some(Opened {
        code: Some(403),
        ..Opened::default()
    });
    assert_eq!(codes(&facts), [], "claude.ai answers so to every program");
    facts.opened = None;
    facts.closed = true;
    facts.active = None;
    assert_eq!(codes(&facts), [Trouble::Blocked]);
    facts.closed = false;
    assert_eq!(codes(&facts), [Trouble::NoServer]);
    facts.way = Way::Blocked;
    assert_eq!(codes(&facts), [Trouble::Blocked]);
}

#[test]
fn a_slow_server_without_a_better_one_says_so() {
    let mut facts = healthy();
    facts.speed_mbps = Some(2.0);
    facts.servers[2].speed_mbps = Some(3.0);
    let told = diagnose(&facts);
    assert!(told.problems[0].detail.contains("по замерам нет"));
}

#[test]
fn route_picture_splits_the_live_site_timing_and_keeps_direct_as_one_leg() {
    let facts = Facts {
        server_connect_ms: Some(48),
        server_protocol: Some("VLESS".into()),
        opened: Some(Opened {
            first_byte_ms: Some(468),
            download_mbps: Some(11.3),
            ..Opened::default()
        }),
        ..healthy()
    };
    let picture = serde_json::to_value(diagnose(&facts)).unwrap();
    assert_eq!(
        picture["routePicture"],
        serde_json::json!({
            "server": {"label":"Финляндия · VLESS","connectMs":48,"approximateRemainingMs":420},
            "firstByteMs":468, "downloadMbps":11.3
        })
    );
    let direct = diagnose(&Facts {
        way: Way::Direct,
        ..facts
    });
    let picture = serde_json::to_value(direct).unwrap();
    assert_eq!(
        picture["routePicture"],
        serde_json::json!({
            "firstByteMs":468, "downloadMbps":11.3
        })
    );
}

#[test]
fn route_picture_omits_missing_or_incomparable_numbers() {
    let facts = Facts {
        opened: None,
        ..healthy()
    };
    let picture = serde_json::to_value(diagnose(&facts)).unwrap();
    assert_eq!(
        picture["routePicture"],
        serde_json::json!({
            "server":{"label":"Финляндия"}
        })
    );

    let whole_only = diagnose(&healthy()).route_picture.unwrap();
    assert_eq!(whole_only.first_byte_ms, Some(480));
    assert_eq!(whole_only.server.unwrap().approximate_remaining_ms, None);
    let inconsistent = Facts {
        server_connect_ms: Some(500),
        ..healthy()
    };
    let server = diagnose(&inconsistent)
        .route_picture
        .unwrap()
        .server
        .unwrap();
    assert_eq!(server.connect_ms, Some(500));
    assert_eq!(server.approximate_remaining_ms, None);
}

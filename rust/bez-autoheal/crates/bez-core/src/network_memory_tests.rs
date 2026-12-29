use super::*;
use serde_json::json;

const DAY: u64 = 86_400_000;

fn run(key: &str, kind: &str, at: u64, rows: Value) -> Value {
    json!({"network":{"key":key,"kind":kind},"finishedAtUnixMs":at,
        "networkChanged":false,"contextChanged":false,"error":null,"results":rows})
}
fn row(id: &str, latency: u32, speed: f64) -> Value {
    json!({"endpoint":id,"reachable":true,"latencyMs":latency,"speedMbps":speed})
}
fn all(runs: &[Value]) -> NetworkMemory {
    runs.iter()
        .fold(NetworkMemory::default(), |memory, run| learn(&memory, run))
}
fn ids(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).to_owned()).collect()
}
fn best(memory: &NetworkMemory, key: &str, kind: &str) -> Option<(String, Source)> {
    advise(memory, &Waits::new(), key, kind, &ids(&["de", "fi", "us"]))
        .map(|advice| (advice.endpoint, advice.source))
}

#[test]
fn every_network_keeps_its_own_best_server() {
    let memory = all(&[
        run(
            "home",
            "wifi",
            DAY,
            json!([row("de", 50, 90.0), row("fi", 60, 20.0)]),
        ),
        run(
            "phone",
            "usb",
            DAY,
            json!([row("de", 90, 0.6), row("fi", 120, 25.0)]),
        ),
    ]);
    assert_eq!(
        best(&memory, "home", "wifi"),
        Some(("de".into(), Source::ThisNetwork))
    );
    // The quicker answer hides a throttled download on the phone.
    assert_eq!(
        best(&memory, "phone", "usb"),
        Some(("fi".into(), Source::ThisNetwork))
    );
}

#[test]
fn a_new_network_borrows_from_its_kind_and_each_network_has_one_voice() {
    let home = |at| {
        run(
            "home",
            "wifi",
            at,
            json!([row("de", 50, 90.0), row("fi", 200, 40.0)]),
        )
    };
    let away = |key: &str| {
        run(
            key,
            "wifi",
            DAY,
            json!([row("de", 900, 1.0), row("fi", 100, 40.0)]),
        )
    };
    let memory = all(&[
        home(DAY),
        home(DAY + 1),
        home(DAY + 2),
        home(DAY + 3),
        away("cafe"),
        away("office"),
        run("phone", "usb", DAY, json!([row("us", 10, 300.0)])),
    ]);
    assert_eq!(
        best(&memory, "hotel", "wifi"),
        Some(("fi".into(), Source::SameKind))
    );
    assert_eq!(best(&memory, "cable", "ethernet"), None);
}

#[test]
fn a_server_that_often_fails_loses_to_a_steady_one() {
    let failed = json!({"endpoint":"de","reachable":false,"latencyMs":null});
    let memory = all(&[
        run(
            "home",
            "wifi",
            DAY,
            json!([row("de", 50, 40.0), row("fi", 90, 40.0)]),
        ),
        run(
            "home",
            "wifi",
            DAY + 1,
            json!([failed.clone(), row("fi", 90, 40.0)]),
        ),
        run(
            "home",
            "wifi",
            DAY + 2,
            json!([failed, row("fi", 90, 40.0)]),
        ),
    ]);
    assert_eq!(best(&memory, "home", "wifi").unwrap().0, "fi");
}

#[test]
fn a_service_refusal_does_not_blame_the_server_but_its_speed_counts() {
    let memory = all(&[
        run("home", "wifi", DAY, json!([row("de", 50, 10.0)])),
        run(
            "home",
            "wifi",
            DAY,
            json!([
            {"endpoint":"de","group":"chatgpt","reachable":false,"speedMbps":20.0},
            {"endpoint":"fi","group":"chatgpt","reachable":true,"latencyMs":5}]),
        ),
    ]);
    let network = &memory.networks["home"];
    assert_eq!(network.routes["de"].tries, 1.0);
    assert_eq!(network.routes["de"].speed_mbps, Some(13.0));
    assert!(!network.routes.contains_key("fi"));
}

#[test]
fn an_interrupted_unknown_or_offline_run_teaches_nothing() {
    let good = run("home", "wifi", DAY, json!([row("de", 50, 10.0)]));
    let with = |field: &str, value: Value| {
        let mut run = good.clone();
        run[field] = value;
        run
    };
    for run in [
        with("networkChanged", json!(true)),
        with("contextChanged", json!(true)),
        with("error", json!("superseded")),
        with("network", json!({"key":"unknown","kind":"unknown"})),
        with("results", json!([{"endpoint":"de","reachable":false}])),
    ] {
        assert_eq!(all(&[run]), NetworkMemory::default());
    }
}

#[test]
fn old_experience_fades_and_forgotten_networks_leave() {
    let memory = all(&[
        run("home", "wifi", DAY, json!([row("de", 50, 10.0)])),
        run("home", "wifi", 4 * DAY, json!([row("de", 50, 10.0)])),
    ]);
    assert_eq!(memory.networks["home"].routes["de"].tries, 1.5);
    let memory = learn(
        &memory,
        &run("cafe", "wifi", 90 * DAY, json!([row("de", 50, 10.0)])),
    );
    assert_eq!(memory.networks.keys().collect::<Vec<_>>(), ["cafe"]);
}

#[test]
fn the_memory_stays_small() {
    let memory = (0..200).fold(NetworkMemory::default(), |memory, index| {
        learn(
            &memory,
            &run(
                &format!("n{index:03}"),
                "wifi",
                DAY + index,
                json!([row("de", 50, 10.0)]),
            ),
        )
    });
    assert_eq!(memory.networks.len(), MAX_NETWORKS);
    assert!(memory.networks.contains_key("n199"));
}

#[test]
fn others_are_asked_only_when_nothing_alike_was_seen() {
    let others: Waits = [
        ("cellular", "fi", 900),
        ("cellular", "de", 2000),
        ("wifi", "us", 100),
    ]
    .into_iter()
    .fold(Waits::new(), |mut waits, (kind, id, wait)| {
        waits
            .entry(kind.into())
            .or_default()
            .insert(id.into(), wait);
        waits
    });
    let ask = |memory: &NetworkMemory, kind: &str| {
        advise(memory, &others, "new", kind, &ids(&["de", "fi", "us"]))
            .map(|advice| (advice.endpoint, advice.source))
    };
    let home = all(&[run("home", "wifi", DAY, json!([row("de", 50, 90.0)]))]);
    assert_eq!(ask(&home, "wifi"), Some(("de".into(), Source::SameKind)));
    for kind in ["usb", "cellular"] {
        assert_eq!(ask(&home, kind), Some(("fi".into(), Source::Others)));
    }
    assert_eq!(ask(&home, "windows"), None);
}

#[test]
fn only_the_kind_and_one_number_per_shared_server_leave_the_device() {
    let memory = all(&[
        run("secret-old", "wifi", DAY, json!([row("de", 50, 90.0)])),
        run(
            "secret-cafe",
            "wifi",
            3 * DAY,
            json!([row("de", 50, 90.0), row("import-x", 9, 90.0)]),
        ),
        run(
            "secret-phone",
            "usb",
            3 * DAY,
            json!([row("fi", 103, 25.0)]),
        ),
        run(
            "secret-other",
            "windows",
            3 * DAY,
            json!([row("fi", 103, 25.0)]),
        ),
    ]);
    let sent = summary(&memory, 2 * DAY, |id| !id.starts_with("import-"));
    assert_eq!(
        serde_json::to_value(&sent).unwrap(),
        json!([["wifi", {"de": 210}], ["cellular", {"fi": 660}]])
    );
}

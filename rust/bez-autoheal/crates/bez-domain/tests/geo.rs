use bez_domain::geo::{plan, GeoPlanRequest};
use serde_json::{json, Value};

fn run(value: Value) -> Value {
    let request: GeoPlanRequest = serde_json::from_value(value).unwrap();
    serde_json::to_value(plan(&request).unwrap()).unwrap()
}
fn candidate(id: &str, country: &str, tier: u8) -> Value {
    json!({"id":id,"kind":"proxy5","catalog_country":country,"failover_tier":tier,"fingerprint":format!("{id}:one")})
}
fn request(operation: &str, now: u64) -> Value {
    json!({"family":"geo_route","schema_version":1,"operation":operation,"now_ms":now,
        "context":"geo-gateway:v1","candidates":[candidate("a","US",2),candidate("b","US",2)],"state":null})
}
fn observation(id: &str, country: &str, latency: f64, at: u64, sample_id: u64) -> Value {
    json!({"id":id,"fingerprint":format!("{id}:one"),"ok":true,"country":country,
        "latency_ms":latency,"observed_at_ms":at,"sample_id":sample_id})
}
fn measured(a: f64, b: f64) -> Value {
    let mut input = request("record", 1_000);
    input["observations"] = json!([
        observation("a", "US", a, 1_000, 1),
        observation("b", "US", b, 1_000, 2)
    ]);
    run(input)
}

#[test]
fn geometry_requires_measured_country_and_never_admits_ru_or_unknown() {
    let mut input = request("record", 1_000);
    input["candidates"] = json!([
        candidate("a", "US", 2),
        candidate("b", "DE", 2),
        candidate("c", "FI", 2)
    ]);
    input["observations"] = json!([
        observation("a", "DE", 50.0, 1_000, 1),
        observation("b", "RU", 1.0, 1_000, 2),
        observation("c", "ZZ", 1.0, 1_000, 3)
    ]);
    let result = run(input);
    assert_eq!(result["groups"]["US"]["ready"], false);
    assert_eq!(result["groups"]["DE"]["selected"], "a");
    assert_eq!(result["groups"]["WORLD"]["selected"], "a");
    assert_eq!(result["choices"]["WORLD"], json!(["a"]));
}
#[test]
fn explicit_tier_precedes_latency_and_default_tiers_are_shared() {
    let mut input = request("record", 1_000);
    input["candidates"][0]["failover_tier"] = json!(0);
    input["observations"] = json!([
        observation("a", "US", 900.0, 1_000, 1),
        observation("b", "US", 10.0, 1_000, 2)
    ]);
    assert_eq!(run(input)["choices"]["US"], json!(["a", "b"]));
    let mut input = request("view", 1_000);
    input["candidates"] = json!([
        {"id":"to-de-httpupgrade","kind":"vps","catalog_country":"DE","fingerprint":"1"},
        {"id":"to-de-tailnet","kind":"vps","catalog_country":"DE","fingerprint":"2"},
        {"id":"to-something","kind":"vps","catalog_country":"US","fingerprint":"3"},
        {"id":"to-fi-ssh-via-us","kind":"vps","catalog_country":"FI","fingerprint":"4"},
        {"id":"proxy5:8.8.8.8:8080","kind":"proxy5","catalog_country":"US","fingerprint":"5"}]);
    let entries = run(input)["groups"]["WORLD"]["candidates"]
        .as_array()
        .unwrap()
        .clone();
    for (id, tier) in [
        ("to-de-httpupgrade", 0),
        ("to-de-tailnet", 1),
        ("to-something", 2),
        ("to-fi-ssh-via-us", 3),
        ("proxy5:8.8.8.8:8080", 3),
    ] {
        assert_eq!(
            entries.iter().find(|entry| entry["id"] == id).unwrap()["failoverTier"],
            tier
        );
    }
}
#[test]
fn hysteresis_holds_nearby_same_tier_and_releases_material_improvement() {
    let first = measured(100.0, 110.0);
    let mut view = request("view", 1_001);
    view["state"] = first["state"].clone();
    view["state"]["scores"]["b"]["latency_ms"] = json!(90.0);
    assert_eq!(run(view.clone())["choices"]["US"][0], "a");
    view["state"]["scores"]["b"]["latency_ms"] = json!(50.0);
    assert_eq!(run(view)["choices"]["US"][0], "b");
}
#[test]
fn record_ewma_and_bounded_history_keep_legacy_rounding() {
    let first = measured(100.0, 500.0);
    let mut next = request("record", 2_000);
    next["state"] = first["state"].clone();
    next["observations"] = json!([observation("a", "US", 200.0, 2_000, 3)]);
    let result = run(next);
    assert_eq!(result["state"]["scores"]["a"]["latency_ms"], 130.0);
    let mut view = request("view", 2_000);
    view["state"] = result["state"].clone();
    view["state"]["scores"]["a"]["history"] =
        json!([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    assert_eq!(
        run(view)["groups"]["US"]["candidates"][0]["stability"],
        0.062
    );
}
#[test]
fn repeated_sample_is_ignored_but_distinct_same_millisecond_samples_count() {
    let first = measured(100.0, 500.0);
    let mut next = request("record", 1_000);
    next["state"] = first["state"].clone();
    next["observations"] = json!([
        observation("a", "US", 100.0, 1_000, 1),
        observation("a", "US", 100.0, 1_000, 3)
    ]);
    let result = run(next);
    assert_eq!(result["state"]["scores"]["a"]["history"], json!([1, 1]));
}
#[test]
fn changed_endpoint_drops_old_score_and_ignores_its_delayed_success() {
    let first = measured(100.0, 500.0);
    let mut next = request("record", 2_000);
    next["state"] = first["state"].clone();
    next["candidates"][0]["fingerprint"] = json!("a:two");
    next["observations"] = json!([observation("a", "US", 1.0, 2_000, 3)]);
    let result = run(next);
    assert!(result["state"]["scores"].get("a").is_none());
    assert_eq!(result["choices"]["US"], json!(["b"]));
}
#[test]
fn failure_removes_route_without_erasing_last_success_or_restarting_anything() {
    let first = measured(100.0, 500.0);
    let mut next = request("record", 2_000);
    next["state"] = first["state"].clone();
    let mut failed = observation("a", "US", 100.0, 2_000, 3);
    failed["ok"] = json!(false);
    failed["country"] = Value::Null;
    failed["latency_ms"] = Value::Null;
    next["observations"] = json!([failed]);
    let result = run(next);
    assert_eq!(result["choices"]["US"], json!(["b"]));
    assert_eq!(result["state"]["scores"]["a"]["last_success_ms"], 1_000);
    assert!(result.get("action").is_none());
}
#[test]
fn freshness_boundary_and_cache_expiry_are_exact() {
    let first = measured(100.0, 500.0);
    let mut view = request("view", 1_801_000);
    view["state"] = first["state"].clone();
    let at_boundary = run(view.clone());
    assert_eq!(at_boundary["groups"]["US"]["ready"], true);
    assert_eq!(at_boundary["valid_until_ms"], 1_801_001);
    view["now_ms"] = json!(1_801_001);
    assert_eq!(run(view)["choices"]["US"], json!([]));
}
#[test]
fn invalid_score_does_not_poison_a_healthy_peer_and_future_sample_is_ignored() {
    let first = measured(100.0, 500.0);
    let mut input = request("record", 1_001);
    input["state"] = first["state"].clone();
    input["state"]["scores"]["a"]["last_success_ms"] = json!(1_002);
    input["observations"] = json!([observation("a", "US", 1.0, 1_002, 3)]);
    let result = run(input);
    assert_eq!(result["choices"]["US"], json!(["b"]));
}
#[test]
fn latency_and_country_proof_are_required_even_when_caller_says_ok() {
    for latency in [Value::Null, json!(-1), json!(60000)] {
        let mut input = request("record", 1_000);
        let mut sample = observation("a", "US", 1.0, 1_000, 1);
        sample["latency_ms"] = latency;
        input["observations"] = json!([sample]);
        assert_eq!(run(input)["choices"]["US"], json!([]));
    }
}
#[test]
fn choices_are_bounded_and_stable_across_candidate_order() {
    let mut input = request("record", 1_000);
    input["candidates"] = json!((0..8)
        .map(|n| candidate(&format!("n{n}"), "US", 2))
        .collect::<Vec<_>>());
    input["observations"] = json!((0..8)
        .map(|n| observation(&format!("n{n}"), "US", 100.0, 1_000, n + 1))
        .collect::<Vec<_>>());
    let expected = run(input.clone());
    input["candidates"].as_array_mut().unwrap().reverse();
    assert_eq!(run(input)["choices"], expected["choices"]);
    assert_eq!(expected["choices"]["US"].as_array().unwrap().len(), 5);
}
#[test]
fn sampling_is_deterministic_bounded_and_only_sample_advances_cursor() {
    let mut input = request("sample", 1_000);
    input["sample_size"] = json!(2);
    input["candidates"] = json!((0..10)
        .map(|n| candidate(&format!("p{n}"), "US", 3))
        .collect::<Vec<_>>());
    input["candidates"]
        .as_array_mut()
        .unwrap()
        .push(json!({"id":"to-vps","kind":"vps","catalog_country":"US","fingerprint":"vps"}));
    let first = run(input.clone());
    assert_eq!(first["probes"], json!(["to-vps", "p0", "p1"]));
    input["state"] = first["state"].clone();
    input["operation"] = json!("view");
    assert_eq!(run(input.clone())["state"]["cursor"], 2);
    input["operation"] = json!("sample");
    assert_eq!(run(input)["probes"], json!(["to-vps", "p2", "p3"]));
}
#[test]
fn selected_and_five_reserves_are_rechecked_before_discovery() {
    let mut input = request("record", 1_000);
    input["candidates"] = json!((0..10)
        .map(|n| candidate(&format!("p{n}"), "US", 3))
        .collect::<Vec<_>>());
    input["observations"] = json!((0..10)
        .map(|n| observation(&format!("p{n}"), "US", 10.0 + n as f64, 1_000, n + 1))
        .collect::<Vec<_>>());
    let first = run(input.clone());
    input["state"] = first["state"].clone();
    input["operation"] = json!("sample");
    input["observations"] = json!([]);
    input["sample_size"] = json!(1);
    let result = run(input);
    assert_eq!(
        result["probes"],
        json!(["p0", "p1", "p2", "p3", "p4", "p5"])
    );
}
#[test]
fn telegram_probe_order_uses_latency_without_geo_stability_cost() {
    let first = measured(100.0, 90.0);
    let mut input = request("view", 1_000);
    input["state"] = first["state"].clone();
    input["state"]["scores"]["b"]["history"] = json!([0, 1]);
    let result = run(input);
    assert_eq!(result["choices"]["US"][0], "a");
    assert_eq!(result["telegram_probe_order"], json!(["b", "a"]));
    assert_eq!(result["summary"]["verified_us_exits"], 2);
    assert_eq!(result["summary"]["checked_candidates"], 2);
}
#[test]
fn no_verified_routes_returns_unavailable_without_a_restart_intent() {
    let result = run(request("view", 1_000));
    assert_eq!(result["summary"]["ready"], false);
    assert_eq!(result["summary"]["stale"], true);
    assert_eq!(result["best_id"], Value::Null);
    assert!(result.get("action").is_none());
}
#[test]
fn schema_duplicates_and_bounds_fail_closed() {
    let mut input = request("view", 1_000);
    input["schema_version"] = json!(2);
    assert!(plan(&serde_json::from_value(input).unwrap()).is_err());
    let mut input = request("view", 1_000);
    input["candidates"][1]["id"] = json!("a");
    assert!(plan(&serde_json::from_value(input).unwrap()).is_err());
    let mut input = request("sample", 1_000);
    input["sample_size"] = json!(65);
    assert!(plan(&serde_json::from_value(input).unwrap()).is_err());
    let mut input = request("view", 1_000);
    input["unexpected"] = json!(true);
    assert!(serde_json::from_value::<GeoPlanRequest>(input).is_err());
}

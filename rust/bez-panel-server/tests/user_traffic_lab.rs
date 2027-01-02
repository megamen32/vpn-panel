use bez_panel_server::{traffic_stats, xray_user_email};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    io::Write,
    process::{Command, Stdio},
};

const A: &str = "11111111-1111-4111-8111-111111111111";
const B: &str = "22222222-2222-4222-8222-222222222222";
const S: &str = "33333333-3333-4333-8333-333333333333";

fn server(role: &str, stats: bool) -> Value {
    let clients = if role == "relay" {
        json!([{"id":A,"email":xray_user_email("alice", 11)},{"id":B,"email":xray_user_email("bob", 12),"level":0}])
    } else {
        json!([{"id":A,"email":"alice-legacy","level":0},{"id":B,"email":xray_user_email("bob", 12)},
               {"id":S,"email":"relay-transport","level":0}])
    };
    let mut doc = json!({
        "log":{"loglevel":"none"},
        "inbounds":[{"listen":"127.0.0.1","port":20001,"tag":"entry","protocol":"vless",
            "settings":{"clients":clients,"decryption":"none"}}],
        "outbounds":[if role == "relay" {
            json!({"tag":"exit","protocol":"vless","settings":{"address":"127.0.0.1","port":20002,
                "id":S,"encryption":"none"}})
        } else { json!({"tag":"direct","protocol":"freedom"}) }],
        "routing":{"rules":[]}
    });
    if stats {
        doc["stats"] = json!({});
        doc["policy"] = json!({"levels":{"0":{"statsUserUplink":true,"statsUserDownlink":true}}});
        doc["api"] = json!({"tag":"api","services":["HandlerService","StatsService"]});
        doc["inbounds"].as_array_mut().unwrap().push(json!({
            "tag":"api","listen":"127.0.0.1","port":20003,"protocol":"dokodemo-door",
            "settings":{"address":"127.0.0.1"}
        }));
        doc["routing"]["rules"] =
            json!([{"type":"field","inboundTag":["api"],"outboundTag":"api"}]);
    }
    doc
}

#[test]
#[ignore = "requires official Xray 26.12.22 (XRAY_261222) and python3"]
fn user_traffic_real_xray() {
    let xray = std::env::var("XRAY_261222").expect("XRAY_261222");
    let owners = traffic_stats::owners(
        [
            (xray_user_email("alice", 11), 1),
            ("alice-legacy".into(), 1),
            (xray_user_email("bob", 12), 2),
            ("relay-transport".into(), 1),
        ],
        &std::collections::BTreeSet::from(["relay-transport".into()]),
    );
    let config = json!({
        "withoutExit": server("exit", false),
        "relay": server("relay", true),
        "exit": server("exit", true),
        "ids": [A,B],
    });
    let mut child = Command::new("python3")
        .arg("tests/user_traffic_lab.py")
        .arg(xray)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(config.to_string().as_bytes())
        .unwrap();
    let result = child.wait_with_output().unwrap();
    assert!(result.status.success());
    let report: Value = serde_json::from_slice(&result.stdout).unwrap();
    println!("{report:#}");
    for (id, series) in report["sources"].as_object().unwrap() {
        let series = series.as_array().unwrap();
        let mut baseline = None;
        let mut total = BTreeMap::new();
        for row in series {
            let counters =
                traffic_stats::parse(&row["stats"].to_string(), traffic_stats::USERS).unwrap();
            let (next, diff, loss) =
                traffic_stats::delta(baseline.as_ref(), counters, &owners, row["same"] == true);
            assert!(!loss);
            baseline = Some(next);
            for (key, [up, down]) in diff {
                let pair = total.entry(key).or_insert([0, 0]);
                pair[0] += up;
                pair[1] += down;
            }
        }
        let rows = traffic_stats::rows(total);
        assert_eq!(
            rows.as_array().unwrap().len(),
            if id == "second" { 1 } else { 2 }
        );
        for row in rows.as_array().unwrap() {
            let user = row["account_id"].as_i64().unwrap().to_string();
            let phases = report["expected"][id][user.as_str()].as_i64().unwrap();
            for (direction, bytes) in [
                ("up", report["upload"].as_i64().unwrap()),
                ("down", report["download"].as_i64().unwrap()),
            ] {
                let predicted = bytes * phases;
                let measured = row[direction].as_i64().unwrap();
                assert!(
                    (predicted - measured).abs() * 20 <= predicted,
                    "{id}/{user}/{direction}: {measured} vs {predicted}"
                );
            }
        }
    }
}

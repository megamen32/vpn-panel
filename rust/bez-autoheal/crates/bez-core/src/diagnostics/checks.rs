//! What the saved rounds of checks tell about the servers of one group.
//!
//! A round that brought no number is counted too: an automatic choice that has
//! measured nothing looks from outside exactly like one that is content.

use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Checks {
    /// Rounds that dealt with the group.
    pub rounds: usize,
    /// The latest rounds in a row where no server of the group gave a number.
    pub empty: usize,
    /// Why the group has its server, in the words of the latest round.
    pub reason: Option<String>,
    pub servers: BTreeMap<String, Numbers>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Numbers {
    pub latency_ms: Option<u32>,
    pub speed_mbps: Option<f64>,
}

const LATEST: usize = 5;

/// The middle of the latest numbers: one lucky or unlucky check decides nothing.
fn usual(newest_first: impl Iterator<Item = f64>) -> Option<f64> {
    let mut values = newest_first
        .filter(|value| value.is_finite() && *value >= 0.0)
        .take(LATEST)
        .collect::<Vec<_>>();
    values.sort_by(f64::total_cmp);
    values.get(values.len() / 2).copied()
}

fn rows(run: &Value) -> impl Iterator<Item = &Value> {
    run["results"].as_array().into_iter().flatten()
}

/// `runs` of the last day; those of another network say nothing about this one.
pub fn checks(runs: &[Value], group: &str, network: &str, members: &[String]) -> Checks {
    let mut runs = runs
        .iter()
        .filter(|run| {
            run["network"]["key"] == network
                && run["networkChanged"] != true
                && run["contextChanged"] != true
        })
        .collect::<Vec<_>>();
    runs.sort_by_key(|run| std::cmp::Reverse(run["finishedAtUnixMs"].as_u64()));
    let of_group = |row: &&Value| row["group"] == group;
    let answered = |row: &&Value| row["reachable"] == true && row["latencyMs"].is_number();
    let decision = |run: &Value| run["autoResult"]["decisions"][group].clone();
    let rounds = runs
        .iter()
        .filter(|run| decision(run).is_object() || rows(run).any(|row| of_group(&row)))
        .collect::<Vec<_>>();
    let numbers = |server: &String| {
        let row = |run: &&'_ Value| {
            rows(run)
                .filter(|row| row["endpoint"] == *server)
                .cloned()
                .collect::<Vec<_>>()
        };
        let all = runs.iter().flat_map(row).collect::<Vec<_>>();
        let latency = all
            .iter()
            .filter(of_group)
            .filter(answered)
            .filter_map(|row| row["latencyMs"].as_f64());
        Numbers {
            latency_ms: usual(latency).map(|value| value.round() as u32),
            // The speed belongs to the server, whichever group asked for it.
            speed_mbps: usual(all.iter().filter_map(|row| row["speedMbps"].as_f64())),
        }
    };
    Checks {
        rounds: rounds.len(),
        empty: rounds
            .iter()
            .take_while(|run| !rows(run).filter(of_group).any(|row| answered(&row)))
            .count(),
        reason: rounds.iter().find_map(|run| {
            let decision = decision(run);
            decision["why"]["text"]
                .as_str()
                .or(decision["reason"].as_str())
                .map(str::to_owned)
        }),
        servers: members
            .iter()
            .map(|server| (server.clone(), numbers(server)))
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn run(at: u64, results: Value, decisions: Value) -> Value {
        json!({"finishedAtUnixMs":at,"network":{"key":"home"},"results":results,
            "autoResult":{"decisions":decisions}})
    }
    fn of(runs: &[Value]) -> Checks {
        checks(runs, "claude", "home", &["de".into(), "us".into()])
    }

    #[test]
    fn rounds_without_a_number_are_counted_though_other_groups_were_measured() {
        let runs = (1..=99)
            .map(|at| {
                run(
                    at,
                    json!([{"group":"main","endpoint":"de","reachable":true,"latencyMs":80,"speedMbps":30.0},
                        {"group":"claude","endpoint":"us","reachable":false,"latencyMs":null}]),
                    json!({"claude":{"status":"unknown","reason":"старые слова"}}),
                )
            })
            .collect::<Vec<_>>();
        let seen = of(&runs);
        assert_eq!((seen.rounds, seen.empty), (99, 99));
        assert_eq!(seen.servers["de"].latency_ms, None);
        assert_eq!(seen.servers["de"].speed_mbps, Some(30.0));
        assert_eq!(seen.servers["us"], Numbers::default());
    }

    #[test]
    fn an_old_number_does_not_hide_that_the_checks_stopped_working() {
        let good = json!([{"group":"claude","endpoint":"de","reachable":true,"latencyMs":80}]);
        let runs = [
            run(1, good, json!({})),
            run(2, json!([]), json!({"claude":{"status":"unavailable"}})),
            run(3, json!([]), json!({"claude":{"status":"unavailable"}})),
        ];
        let seen = of(&runs);
        assert_eq!((seen.rounds, seen.empty), (3, 2));
    }

    #[test]
    fn numbers_are_the_middle_of_the_latest_and_of_this_network() {
        let row =
            |ms: u64| json!([{"group":"claude","endpoint":"de","reachable":true,"latencyMs":ms}]);
        let mut runs = [(1, 9000), (2, 100), (3, 110), (4, 5000), (5, 120), (6, 90)]
            .map(|(at, ms)| run(at, row(ms), json!({})))
            .to_vec();
        let mut elsewhere = run(9, row(1), json!({}));
        elsewhere["network"]["key"] = json!("cafe");
        runs.push(elsewhere);
        let seen = of(&runs);
        assert_eq!((seen.rounds, seen.empty), (6, 0));
        assert_eq!(seen.servers["de"].latency_ms, Some(110));
    }

    #[test]
    fn the_reason_of_the_choice_wins_over_the_report_of_the_switch() {
        let old = run(1, json!([]), json!({"claude":{"reason":"раньше"}}));
        let new = run(
            2,
            json!([]),
            json!({"claude":{"reason":"подтверждён","why":{"code":"too-slow","text":"Прежний стал медленным"}}}),
        );
        assert_eq!(
            of(&[old, new]).reason.as_deref(),
            Some("Прежний стал медленным")
        );
    }
}

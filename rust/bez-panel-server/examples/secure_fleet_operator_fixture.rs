use bez_panel_server::secure_config_transaction::{run_fleet_fixture_operator, FleetFixtureMode};
use std::path::Path;
fn parse(v: &str) -> Option<[u8; 32]> {
    if v.len() != 64
        || !v
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    {
        return None;
    }
    hex::decode(v).ok()?.try_into().ok()
}
fn run() -> Option<serde_json::Value> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mode = args.first()?.as_str();
    let root = Path::new(args.get(1)?);
    let (mode, start) = match mode {
        "inspect" => (FleetFixtureMode::Inspect, 2),
        "apply" => (
            FleetFixtureMode::Apply {
                expected: parse(args.get(2)?)?,
                candidate: parse(args.get(3)?)?,
            },
            4,
        ),
        "rollback" => (
            FleetFixtureMode::Rollback {
                backup: parse(args.get(2)?)?,
                expected: parse(args.get(3)?)?,
            },
            4,
        ),
        _ => return None,
    };
    let selected = args.get(start..)?;
    run_fleet_fixture_operator(root, mode, selected).ok()
}
fn main() {
    match run() {
        Some(r) => println!("{r}"),
        None => {
            eprintln!("secure fleet fixture operator denied");
            std::process::exit(1)
        }
    }
}

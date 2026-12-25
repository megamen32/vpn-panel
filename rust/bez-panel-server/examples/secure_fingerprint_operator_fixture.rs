//! Explicit test-only narrow operator CLI. Never staged or enabled by default.
use bez_panel_server::secure_config_transaction::{
    run_fingerprint_fixture_operator, FingerprintFixtureMode,
};
use std::path::Path;
fn revision(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    {
        return None;
    }
    hex::decode(s).ok()?.try_into().ok()
}
fn run() -> Option<serde_json::Value> {
    let a: Vec<_> = std::env::args().skip(1).collect();
    let (path, mode) = match a.as_slice() {
        [cmd, root] if cmd == "inspect" => (root, FingerprintFixtureMode::Inspect),
        [cmd, root, expected] if cmd == "apply" => {
            (root, FingerprintFixtureMode::Apply(revision(expected)?))
        }
        [cmd, root, backup, expected] if cmd == "rollback" => (
            root,
            FingerprintFixtureMode::Rollback {
                backup: revision(backup)?,
                expected: revision(expected)?,
            },
        ),
        _ => return None,
    };
    run_fingerprint_fixture_operator(Path::new(path), mode).ok()
}
fn main() {
    match run() {
        Some(v) => println!("{v}"),
        None => {
            eprintln!("secure fingerprint fixture operator denied");
            std::process::exit(1)
        }
    }
}

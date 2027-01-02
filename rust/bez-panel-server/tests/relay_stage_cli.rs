#![cfg(all(unix, feature = "subscription-pg-sqlx"))]

use serde_json::{json, Value};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::process::{Command, Output};

fn private_json(path: &Path, doc: &Value) {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all(&serde_json::to_vec(doc).unwrap()).unwrap();
}

fn run(root: &Path, source: &Path, args: &[&Path]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_bp-relays"))
        .current_dir(root)
        .env("VPN_PANEL_SECURE_CONFIG", source)
        .env("VPN_PANEL_INFRA_CONFIG", root.join("infra.json"))
        .env_remove("DATABASE_URL")
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn stage_existing_relay_config_without_touching_it_or_using_the_database() {
    let root = tempfile::tempdir().unwrap();
    let root = root.path();
    let source = root.join("source.json");
    let reviewed = root.join("reviewed.json");
    let wrong = root.join("wrong.json");
    let candidate = root.join("candidate.json");
    let parity: Value =
        serde_json::from_str(include_str!("../src/xray_generate/parity.json")).unwrap();
    let raw = &parity
        .as_array()
        .unwrap()
        .iter()
        .find(|case| {
            case["id"] == "regional-relays"
                && case["config"]["outbounds"].as_array().unwrap().len() == 5
        })
        .unwrap()["secure"];
    private_json(&source, raw);
    private_json(&root.join("infra.json"), &json!({}));
    private_json(&wrong, &json!({"unknown":"192.0.2.15"}));
    let pins = json!({
        "to-de-httpupgrade":"192.0.2.15",
        "to-de-ws":"192.0.2.15",
        "to-de-reality-firefox":"192.0.2.15",
        "to-us-cdn2":"192.0.2.16"
    });
    private_json(&reviewed, &pins);
    let before = fs::read(&source).unwrap();
    let role = Path::new("regional-relays");
    let stage = Path::new("stage:relay-exit-pins");
    let preflight = Path::new("check:xray-relay-config");

    assert!(!run(root, &source, &[preflight, role]).status.success());
    assert!(!run(root, &source, &[stage, &wrong, &candidate, role])
        .status
        .success());
    assert!(!candidate.exists());
    let output = run(root, &source, &[stage, &reviewed, &candidate, role]);
    assert!(output.status.success(), "stage failed: {:?}", output.status);
    assert_eq!(
        serde_json::from_slice::<Value>(&output.stdout).unwrap(),
        json!({"serverId":"regional-relays","approvedTransports":4})
    );
    assert_eq!(fs::read(&source).unwrap(), before);
    let staged_bytes = fs::read(&candidate).unwrap();
    let staged: Value = serde_json::from_slice(&staged_bytes).unwrap();
    assert_eq!(
        staged["server_configs"]["regional-relays"]["relay_exit_pins"],
        pins
    );
    assert_eq!(staged["server_configs"]["ru"], raw["server_configs"]["ru"]);
    assert_eq!(
        fs::metadata(&candidate).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(run(root, &candidate, &[preflight, role]).status.success());
    assert!(!run(root, &source, &[stage, &reviewed, &candidate, role])
        .status
        .success());
    assert_eq!(fs::read(&candidate).unwrap(), staged_bytes);
    assert_eq!(fs::read(&source).unwrap(), before);
}

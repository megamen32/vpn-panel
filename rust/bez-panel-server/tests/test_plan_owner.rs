#![cfg(all(target_os = "linux", feature = "subscription-pg-sqlx"))]
use bez_panel_server::test_plan_owner::{Error, TestPlanOwner};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::PathBuf,
    sync::{Arc, Barrier},
    thread,
    time::{SystemTime, UNIX_EPOCH},
};
struct Lab(PathBuf);
impl Lab {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "bezvpn-test-plan-actual-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path)
    }
}
impl Drop for Lab {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn sha(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
#[test]
fn explicit_owner_actual_files_concurrent_changes_and_rollback() {
    let lab = Lab::new();
    let path = lab.0.join("test-plan.json");
    let original = json!({"httpChecks":[],"opaque":{"keep":[1,false,"value"]},"testTargets":[
    {"id":"a","label":"A","runner":"ssh","sshHost":"fixture.invalid","sshPort":22,"mode":"native","engine":"xray","enabled":false,"unknown":{"keep":true}},
    {"id":"b","label":"B","runner":"ssh","sshHost":"fixture.invalid","sshPort":22,"mode":"docker","engine":"xray","enabled":false}
    ]});
    let raw = serde_json::to_vec(&original).unwrap();
    fs::write(&path, &raw).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(TestPlanOwner::open(&path).is_err());
    assert_eq!(
        TestPlanOwner::fence(&path, &"0".repeat(64)),
        Err(Error::Conflict)
    );
    TestPlanOwner::fence(&path, &sha(&raw)).unwrap();
    let owner = Arc::new(TestPlanOwner::open(&path).unwrap());
    let start = Arc::new(Barrier::new(2));
    let jobs = ["a", "b"]
        .into_iter()
        .map(|id| {
            let owner = owner.clone();
            let start = start.clone();
            (
                id,
                thread::spawn(move || {
                    start.wait();
                    owner.set_enabled(id, true)
                }),
            )
        })
        .collect::<Vec<_>>();
    let done = jobs
        .into_iter()
        .map(|(id, job)| (id, job.join().unwrap()))
        .collect::<Vec<_>>();
    for (id, result) in done {
        match result {
            Ok(_) => {}
            Err(Error::Conflict) => {
                owner.set_enabled(id, true).unwrap();
            }
            Err(e) => panic!("{e:?}"),
        }
    }
    let mut expected = original.clone();
    for row in expected["testTargets"].as_array_mut().unwrap() {
        row["enabled"] = json!(true);
    }
    let bytes = fs::read(&path).unwrap();
    assert_eq!(serde_json::from_slice::<Value>(&bytes).unwrap(), expected);
    assert_eq!(
        owner.set_enabled("absent", false),
        Err(Error::UnknownTarget)
    );
    assert_eq!(
        owner.set_enabled("../bad", true),
        Err(Error::InvalidRequest)
    );
    assert_eq!(
        TestPlanOwner::rollback(&path, &sha(&raw)),
        Err(Error::Conflict)
    );
    let pending = lab.0.join(".test-plan.json.pending");
    fs::write(&pending, b"unknown").unwrap();
    assert_eq!(owner.set_enabled("a", false), Err(Error::Unavailable));
    assert_eq!(fs::read(&path).unwrap(), bytes);
    fs::remove_file(pending).unwrap();
    TestPlanOwner::rollback(&path, &sha(&bytes)).unwrap();
    assert_eq!(owner.set_enabled("a", false), Err(Error::Unavailable));
    assert_eq!(fs::read(&path).unwrap(), bytes);
}

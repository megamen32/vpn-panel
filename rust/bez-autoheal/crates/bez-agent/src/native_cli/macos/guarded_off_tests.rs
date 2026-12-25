use super::*;
#[test]
fn only_a_verified_zero_ownership_record_clears_the_proxy() {
    let safe = json!({"state":"off","verified":true,"durableRestore":true,"writerStopped":true,
                          "remainingOwnedGroups":0,"uncertainGenerations":0});
    assert!(proxy_ownership_cleared(&safe));
    for (field, value) in [
        ("remainingOwnedGroups", json!(1)),
        ("uncertainGenerations", json!(1)),
        ("state", json!("active")),
        ("writerStopped", json!(false)),
    ] {
        let mut changed = safe.clone();
        changed[field] = value;
        assert!(!proxy_ownership_cleared(&changed));
    }
    let mut incomplete = safe;
    incomplete
        .as_object_mut()
        .unwrap()
        .remove("uncertainGenerations");
    assert!(!proxy_ownership_cleared(&incomplete));
}

#[test]
fn launchctl_must_identify_the_exact_absent_job() {
    let name = "com.bezrabotnyi.bez-vpn";
    let missing = format!("Bad request.\nCould not find service \"{name}\" in domain for system\n");
    assert!(launch_job_absence(113, "", &missing, name));
    assert!(!launch_job_absence(1, "", &missing, name));
    assert!(!launch_job_absence(
        113,
        "",
        &missing,
        "com.bezrabotnyi.bez"
    ));
    assert!(!launch_job_absence(113, "", "Permission denied", name));
    assert!(!launch_job_absence(
        113,
        "unexpected stdout",
        &missing,
        name
    ));
}

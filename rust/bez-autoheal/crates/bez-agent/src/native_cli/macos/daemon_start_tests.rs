use super::*;

#[test]
fn loaded_idle_xray_requires_start_even_with_nested_active_state() {
    let out = "gui/501/com.bezrabotnyi.bez = {\n\tstate = not running\n\truns = 0\n\tproxy = {\n\t\tstate = active\n\t}\n}\n";
    assert_eq!(
        daemon_start_action(0, out, "", LABEL).unwrap(),
        DaemonStart::Kickstart
    );
}

#[test]
fn running_or_transitioning_xray_is_not_restarted() {
    for state in ["running", "spawn scheduled", "starting", "stopping"] {
        let out = format!("gui/501/com.bezrabotnyi.bez = {{\n\tstate = {state}\n}}\n");
        assert_eq!(
            daemon_start_action(0, &out, "", LABEL).unwrap(),
            DaemonStart::Wait
        );
    }
}

#[test]
fn nested_or_ambiguous_stopped_state_does_not_kickstart() {
    for out in [
        "job = {\n\tstate = running\n\tproxy = {\n\t\tstate = not running\n\t}\n}",
        "job = {\n\tstate = not running\n\tstate = running\n}",
    ] {
        assert_eq!(
            daemon_start_action(0, out, "", LABEL).unwrap(),
            DaemonStart::Wait
        );
    }
}

#[test]
fn only_a_proven_missing_job_is_bootstrapped() {
    let absent =
        format!("Bad request.\nCould not find service \"{LABEL}\" in domain for user gui: 501\n");
    assert_eq!(
        daemon_start_action(113, "", &absent, LABEL).unwrap(),
        DaemonStart::Bootstrap
    );
    assert!(daemon_start_action(1, "", "Permission denied", LABEL).is_err());
    assert!(daemon_start_action(
        113,
        "",
        "Could not find service \"other\" in domain for user gui: 501",
        LABEL
    )
    .is_err());
}
